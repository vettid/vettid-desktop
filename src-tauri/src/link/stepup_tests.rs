//! A desktop's step-up requests held for the phone (stepup.rs), against
//! the fake vault: each outcome the vault can give, and what this desktop
//! shows before it gives one.

use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use tokio::sync::Mutex;
use vettid_device::pairing::SystemClock;
use vettid_vms::strict_json::Builder;
use vettid_vms::envelope::format_ts;

use super::fake::{owner_check, FakeVault};
use super::ops::{link_run_with, How, OpError, OP_TIMEOUT, OP_UNCONFIRMED_EXPIRED_NOTICE};
use super::shape::BadShape;
use super::stepup::{Outcome, StepUp, STEP_UP_DENIED_NOTICE, STEP_UP_ENDED_NOTICE, STEP_UP_TIMEOUT_NOTICE};
use super::Link;

fn any(v: &serde_json::Value) -> Result<serde_json::Value, BadShape> {
    Ok(v.clone())
}

async fn live(dir: &std::path::Path) -> (FakeVault, Link<FakeVault, SystemClock>) {
    let (vault, mut link) = FakeVault::paired(dir);
    vault.set_session(Some(("s-1", Utc::now() + TimeDelta::hours(1))));
    link.read_status().await.unwrap();
    assert!(link.snapshot(Utc::now()).active_at(Utc::now()));
    vault.hold_for_phone("block.add");
    vault.hold_for_phone("connection.remove");
    (vault, link)
}

fn block() -> serde_json::Value {
    serde_json::json!({"connection_id": "c-1"})
}

/// Send a block that the vault holds: answered `waiting` at once (not after
/// the operation's whole wait), and followed as waiting under the id the
/// vault holds.
async fn held_block(vault: &FakeVault, link: &mut Link<FakeVault, SystemClock>) -> String {
    let started = std::time::Instant::now();
    assert_eq!(link.op("block.add", &block(), any, true).await, Err(OpError::Waiting));
    assert!(started.elapsed() < OP_TIMEOUT.to_std().unwrap() / 2, "the wait ended on approval.waiting");
    let (held, _) = vault.held();
    assert_eq!(held.len(), 1);
    let s = only(link);
    assert_eq!((s.request_id.as_str(), s.kind.as_str(), s.connection_id.as_deref(), &s.outcome), (held[0].as_str(), "block.add", Some("c-1"), &Outcome::Waiting));
    assert!(link.unconfirmed.is_none(), "held, so not kept as unconfirmed");
    assert!(link.step_ups_changed, "the views are told with the next collect");
    held[0].clone()
}

fn only(link: &Link<FakeVault, SystemClock>) -> StepUp {
    let all = link.step_ups();
    assert_eq!(all.len(), 1, "{all:?}");
    all[0].clone()
}

#[tokio::test]
async fn an_approved_block_is_done_only_on_the_vaults_ok() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    // Collected with nothing decided: still waiting, and nothing changed
    // after the first collect told the views.
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Waiting);
    assert_eq!(link.take_inbound().messages, vec![super::inbound::Inbound::StepUps]);
    link.collect().await;
    assert!(link.take_inbound().messages.is_empty());
    vault.decide(Ok(r#"{"block_id":"b-1"}"#));
    link.collect().await;
    let s = only(&link);
    assert_eq!((s.outcome.code(), s.settled_at.is_some()), ("done", true));
    // The views are told to read the held requests again; the answer
    // itself isn't one for them.
    assert_eq!(link.take_inbound().messages, vec![super::inbound::Inbound::StepUps]);
    link.collect().await;
    assert!(link.take_inbound().messages.is_empty(), "told once");
}

#[tokio::test]
async fn a_denied_timed_out_or_refused_request_isnt_done() {
    for (code, want, notice) in [
        ("denied", Outcome::Denied, STEP_UP_DENIED_NOTICE),
        ("approval_timeout", Outcome::Timeout, STEP_UP_TIMEOUT_NOTICE),
        ("session_required", Outcome::Ended, STEP_UP_ENDED_NOTICE),
        ("not_found", Outcome::Failed("not_found".into()), super::ops::OP_NOT_FOUND_NOTICE),
        ("exists", Outcome::Failed("exists".into()), super::ops::OP_FAILED_NOTICE),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (vault, mut link) = live(dir.path()).await;
        held_block(&vault, &mut link).await;
        vault.decide(Err(code));
        link.collect().await;
        let s = only(&link);
        assert_eq!((&s.outcome, s.outcome.notice()), (&want, notice), "{code}");
        assert!(link.snapshot(Utc::now()).active_at(Utc::now()), "{code}: the session stays as the vault said");
    }
}

#[tokio::test]
async fn a_removal_is_held_the_same_way() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    assert_eq!(link.op("connection.remove", &block(), any, true).await, Err(OpError::Waiting));
    assert_eq!(only(&link).kind, "connection.remove");
    vault.decide(Ok("{}"));
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Done);
}

/// The person's End session: the vault answers held requests `denied`
/// (§6.8), so they are ended at once, with no collect; the late `denied`
/// changes nothing.
#[tokio::test]
async fn end_session_ends_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    link.end().await.unwrap();
    let s = only(&link);
    assert_eq!((&s.outcome, s.outcome.notice()), (&Outcome::Ended, STEP_UP_ENDED_NOTICE));
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Ended);
}

/// An app ended the session (`device.session.ended{reason: "ended"}`).
#[tokio::test]
async fn an_app_ending_the_session_ends_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    vault.event_now("device.session.ended", r#"{"reason":"ended"}"#, None);
    vault.set_session(None);
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Ended);
}

/// A session request denied isn't an end: a request held under the current
/// session waits on.
#[tokio::test]
async fn a_denied_session_request_doesnt_end_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    vault.event_now("device.session.ended", r#"{"reason":"denied"}"#, None);
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Waiting);
}

/// A hold: the vault answers held requests `owner_check_required`
/// (§3.6.3). Learned from that answer, or from the hold itself when its
/// answer isn't collected (no collects run while held).
#[tokio::test]
async fn a_hold_ends_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    vault.hold(true, "");
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Held);

    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    // Held as the status says, its answer not collected.
    vault.set_owner_check(Some(owner_check("held", true, "")));
    link.refresh().await.unwrap();
    assert_eq!(only(&link).outcome, Outcome::Held);
}

/// No answer by its time: unknown, never done or not done.
#[tokio::test]
async fn no_answer_in_time_is_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    link.step_ups[0].until = Utc::now() - TimeDelta::seconds(1);
    link.collect().await;
    let s = only(&link);
    assert_eq!((&s.outcome, s.outcome.notice()), (&Outcome::Unknown, OP_UNCONFIRMED_EXPIRED_NOTICE));
    // A settled one goes after a while; until then, dismissed by the view.
    link.dismiss_step_up(&s.request_id);
    assert!(link.step_ups().is_empty());
}

/// A waiting one can't be dismissed; a settled one is kept a while only.
#[tokio::test]
async fn settled_ones_are_kept_a_while() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let id = held_block(&vault, &mut link).await;
    link.dismiss_step_up(&id);
    assert_eq!(only(&link).outcome, Outcome::Waiting);
    vault.decide(Err("denied"));
    link.collect().await;
    link.step_ups[0].settled_at = Some(Utc::now() - super::stepup::SETTLED_KEEP);
    link.collect().await;
    assert!(link.step_ups().is_empty());
}

/// The vault's `approval.waiting` lost or late: the block is unconfirmed
/// and kept (as any change), then followed when the late one comes, and
/// settled by the vault's answer.
#[tokio::test]
async fn a_late_approval_waiting_is_followed() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.quiet_waiting();
    assert_eq!(link.op("block.add", &block(), any, true).await, Err(OpError::Unconfirmed));
    let (held, _) = vault.held();
    assert_eq!(link.unconfirmed.as_ref().map(|p| p.id.clone()), Some(held[0].clone()));
    let body = Builder::new().string("approval_id", "ap-x").string("request_id", &held[0]).string("exp", &format_ts(Utc::now() + TimeDelta::minutes(5))).finish();
    vault.event_now("approval.waiting", &body, None);
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Waiting);
    assert!(link.unconfirmed.is_none());
    vault.decide(Err("denied"));
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Denied);
}

/// Lost for good: the vault's answer to the kept block still settles it.
#[tokio::test]
async fn the_answer_to_a_kept_block_settles_it() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.quiet_waiting();
    assert_eq!(link.op("block.add", &block(), any, true).await, Err(OpError::Unconfirmed));
    vault.decide(Ok(r#"{"block_id":"b-1"}"#));
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Done);
    assert!(link.unconfirmed.is_none());
}

/// An `approval.waiting` naming nothing this desktop sent, or one that
/// doesn't check out: followed as nothing, and not for the views.
#[tokio::test]
async fn a_stray_approval_waiting_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let body = Builder::new().string("approval_id", "ap-x").string("request_id", "nope").string("exp", &format_ts(Utc::now())).finish();
    vault.event_now("approval.waiting", &body, None);
    vault.event_now("approval.waiting", "{}", None);
    link.collect().await;
    assert!(link.step_ups().is_empty());
    let b = link.take_inbound();
    assert!(b.messages.is_empty() && !b.resync);
}

/// Through the command's path: the operation answers the held request's
/// id, so the view can match its outcome; the link isn't held meanwhile.
#[tokio::test]
async fn the_command_gets_the_held_requests_id() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, link) = live(dir.path()).await;
    let s = Arc::new(Mutex::new(Some(link)));
    let ran = link_run_with(&s, || true, || false, |_| {}, std::future::pending(), "block.add", block(), any, How::Change).await;
    assert_eq!(ran.result, Err(OpError::Waiting));
    let (held, _) = vault.held();
    let (id, until) = ran.pending.expect("the held request's id");
    assert_eq!(id, held[0]);
    // The approval's exp (5 min) plus the clock skew (5 min); not the cap
    // the exp is checked against (10 min, plus the skew).
    assert!(until > Utc::now() + TimeDelta::minutes(9) && until < Utc::now() + TimeDelta::minutes(11), "{until}");
    // The link is free while it waits.
    assert!(s.try_lock().is_ok());
}

/// The answer is still taken past the request's own `exp` (2 minutes):
/// the request stays armed to the approval's `exp`.
#[tokio::test]
async fn the_answer_is_armed_to_the_approvals_exp() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    let id = held_block(&vault, &mut link).await;
    let until = link.session.armed_until(&id).expect("armed");
    assert!(until >= only(&link).until, "{until} < {}", only(&link).until);
}

/// The member decided at once: the answer comes in the same collect as the
/// `approval.waiting`, and settles the request there and then.
#[tokio::test]
async fn an_answer_with_its_approval_waiting_settles_it() {
    for (a, want) in [(Ok(r#"{"block_id":"b-1"}"#), Outcome::Done), (Err("denied"), Outcome::Denied)] {
        let dir = tempfile::tempdir().unwrap();
        let (vault, mut link) = live(dir.path()).await;
        vault.decide_at_once(a);
        let s = Arc::new(Mutex::new(Some(link)));
        let ran = link_run_with(&s, || true, || false, |_| {}, std::future::pending(), "block.add", block(), any, How::Change).await;
        assert_eq!(ran.result, Err(OpError::Waiting));
        let mut g = s.lock().await;
        link = g.take().unwrap();
        assert_eq!(only(&link).outcome, want, "{a:?}");
        assert_eq!(ran.pending.map(|p| p.0), Some(only(&link).request_id), "the view can still match it");
    }
}

/// A late `approval.waiting` for a kept block, collected while another
/// operation waits: followed, and that operation's answer doesn't carry
/// the block's id.
#[tokio::test]
async fn a_late_approval_waiting_doesnt_attach_to_another_operation() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    vault.quiet_waiting();
    assert_eq!(link.op("block.add", &block(), any, true).await, Err(OpError::Unconfirmed));
    let (held, _) = vault.held();
    let body = Builder::new().string("approval_id", "ap-x").string("request_id", &held[0]).string("exp", &format_ts(Utc::now() + TimeDelta::minutes(5))).finish();
    vault.event_now("approval.waiting", &body, None);
    vault.answer("connection.get", Ok(r#"{"id":"c-2"}"#));
    let s = Arc::new(Mutex::new(Some(link)));
    let ran = link_run_with(&s, || true, || false, |_| {}, std::future::pending(), "connection.get", serde_json::json!({"connection_id": "c-2"}), any, How::Read).await;
    assert!(ran.result.is_ok());
    assert_eq!(ran.pending, None);
    let g = s.lock().await;
    assert_eq!(only(g.as_ref().unwrap()).outcome, Outcome::Waiting, "followed all the same");
}

/// An end or a hold older than the request's hold (messages arrive in no
/// order, §8.4) says nothing of it: it waits on.
#[tokio::test]
async fn an_older_end_or_hold_doesnt_settle_a_newer_request() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    let before = only(&link).held_at.unwrap() - TimeDelta::seconds(30);
    vault.event("device.session.ended", r#"{"reason":"ended"}"#, before);
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Waiting, "an older end");

    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    let before = only(&link).held_at.unwrap() - TimeDelta::seconds(30);
    let deadline = format_ts(Utc::now() - TimeDelta::hours(1));
    vault.event("vault.held", &format!(r#"{{"deadline":"{deadline}","waiting":{{"messages":0,"requests":0,"calls":0,"other":0}}}}"#), before);
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Waiting, "an older hold");
}

/// A newer `vault.held` settles it (the vault answered it
/// `owner_check_required` when the hold began).
#[tokio::test]
async fn a_newer_hold_notice_settles_it() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    let deadline = format_ts(Utc::now() - TimeDelta::hours(1));
    vault.event_now("vault.held", &format!(r#"{{"deadline":"{deadline}","waiting":{{"messages":0,"requests":0,"calls":0,"other":0}}}}"#), None);
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Held);
}

/// A clock set back doesn't keep it waiting past its monotonic deadline.
#[tokio::test]
async fn the_monotonic_deadline_ends_the_wait_too() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    held_block(&vault, &mut link).await;
    // The wall clock says hours are left; the monotonic deadline has passed.
    link.step_ups[0].until = Utc::now() + TimeDelta::hours(1);
    link.step_ups[0].deadline = Some(tokio::time::Instant::now());
    link.collect().await;
    assert_eq!(only(&link).outcome, Outcome::Unknown);
}

/// A ninth held request: the oldest of eight waiting is said unknown and
/// dropped, never silently lost as waiting.
#[tokio::test]
async fn a_ninth_held_request_makes_room() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, mut link) = live(dir.path()).await;
    for i in 0..9 {
        let body = serde_json::json!({"connection_id": format!("c-{i}")});
        assert_eq!(link.op("block.add", &body, any, true).await, Err(OpError::Waiting), "{i}");
    }
    let all = link.step_ups();
    assert_eq!(all.len(), super::stepup::MAX_HELD);
    assert!(all.iter().all(|s| s.outcome == Outcome::Waiting));
    assert_eq!(all[0].connection_id.as_deref(), Some("c-1"), "c-0 made room");
    let _ = vault;
}
