//! DC2 (CALLS-PLAN DD5): the ring measurement through the desktop's own
//! collect path, [`Pumped`] over the real relay client ([`Http`], rustls),
//! as the link's collect loop drives it: wait until the task queued
//! something (at most 5 s), then collect with `wait=0`.
//!
//! **DEVELOPMENT ONLY, run by hand** (ignored, and only with the
//! `dev-relay` feature, which no release build compiles): against a local
//! relay behind a stand-in for the dev stack's control port and TLS front
//! (vettid-desktop `spike/dc2/collect -scenario devfront`), never a shared
//! relay. Throwaway keys, made here.
//!
//! ```text
//! DC2_CTL=http://127.0.0.1:18182 DC2_N=20 cargo test -p vettid-device \
//!   --features dev-relay --test dc2_ring -- --ignored --nocapture
//! ```
#![cfg(feature = "dev-relay")]

use std::time::Duration;

use chrono::Utc;
use ed25519_dalek::SigningKey;
use rand::{Rng, RngCore};
use tokio::time::Instant;
use vettid_device::pump::Pumped;
use vettid_device::token::mint_for_vault;
use vettid_device::transport::{Http, Transport};
use vettid_relay::auth::mailbox_id;
use vettid_relay::dev::{DevRelay, DEV_RELAY_URL};

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn key() -> SigningKey {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    SigningKey::from_bytes(&b)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "by hand, against a local relay (see the file's doc)"]
async fn ring_through_the_pump() {
    let ctl = std::env::var("DC2_CTL").expect("DC2_CTL: the stand-in's control port");
    let n: usize = std::env::var("DC2_N").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
    let dev = DevRelay::from_stack(&ctl).await.expect("the stand-in's control port");
    let (desk_key, sender_key) = (key(), key());
    let desk = Pumped::new(Http::dev(desk_key.clone(), dev.clone()));
    let pump = desk.handle();
    let sender = Http::dev(sender_key.clone(), dev);
    desk.register(DEV_RELAY_URL).await.expect("register the desktop");
    sender.register(DEV_RELAY_URL).await.expect("register the sender");
    let (token, _) = mint_for_vault(&desk_key, DEV_RELAY_URL, &sender_key.verifying_key(), Utc::now(), 0).expect("token");
    let mailbox = mailbox_id(&desk_key.verifying_key());

    pump.set_background(true);
    let _ = desk.collect_since(DEV_RELAY_URL, 0, 32).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let requests_at_start = pump.requests();
    let started = Instant::now();

    let mut lats = Vec::new();
    let mut afters = Vec::new();
    for i in 0..n {
        let gap = rand::thread_rng().gen_range(500..27_000);
        tokio::time::sleep(Duration::from_millis(gap)).await;
        let tag = format!("ring-{i}");
        let t0 = Instant::now();
        sender.deposit(DEV_RELAY_URL, &mailbox, &token, tag.as_bytes()).await.expect("deposit");
        let deposited = t0.elapsed();
        let lat = 'found: loop {
            pump.wait_queued(Duration::from_secs(5)).await;
            let (msgs, _) = desk.collect_since(DEV_RELAY_URL, 0, 32).await.expect("collect");
            let hit = msgs.iter().any(|m| m.payload == tag.as_bytes()).then(|| t0.elapsed());
            // Acked one by one after the batch, as the engine does (after
            // storing it).
            for m in msgs {
                desk.ack(DEV_RELAY_URL, &m.msg_id).await.expect("ack");
            }
            if let Some(l) = hit {
                break 'found l;
            }
            assert!(t0.elapsed() < Duration::from_secs(70), "{tag} never came");
        };
        let after = lat - deposited;
        println!(r#"{{"tag":"{tag}","lat_ms":{:.1},"deposit_ms":{:.1},"after_deposit_ms":{:.1}}}"#, ms(lat), ms(deposited), ms(after));
        lats.push(ms(lat));
        afters.push(ms(after));
    }
    let minutes = started.elapsed().as_secs_f64() / 60.0;
    let collects = pump.requests() - requests_at_start;
    lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
    afters.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |p: f64| lats[((p * lats.len() as f64).ceil() as usize).max(1) - 1];
    let qa = |p: f64| afters[((p * afters.len() as f64).ceil() as usize).max(1) - 1];
    println!(r#"{{"summary":"after_deposit","median_ms":{:.1},"p90_ms":{:.1},"max_ms":{:.1}}}"#, qa(0.5), qa(0.9), afters[afters.len() - 1]);
    println!(
        r#"{{"summary":"pump","samples":{},"min_ms":{:.1},"median_ms":{:.1},"p90_ms":{:.1},"max_ms":{:.1},"over_2s":{},"over_5s":{},"collects":{},"minutes":{:.2},"collects_per_min":{:.2}}}"#,
        lats.len(),
        lats[0],
        q(0.5),
        q(0.9),
        lats[lats.len() - 1],
        lats.iter().filter(|l| **l > 2000.0).count(),
        lats.iter().filter(|l| **l > 5000.0).count(),
        collects,
        minutes,
        collects as f64 / minutes
    );
}

/// The ICE trickle through the same path: 12 deposits 30 ms apart (each
/// its own task, as the vault's deposits are independent), collected as
/// the link does, with the engine's acks one by one after each batch
/// (they hold the link's lock). Arrival is when a collect returned the
/// message.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "by hand, against a local relay (see the file's doc)"]
async fn ice_through_the_pump() {
    let ctl = std::env::var("DC2_CTL").expect("DC2_CTL: the stand-in's control port");
    let rounds: usize = std::env::var("DC2_N").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
    let dev = DevRelay::from_stack(&ctl).await.expect("the stand-in's control port");
    let (desk_key, sender_key) = (key(), key());
    let desk = Pumped::new(Http::dev(desk_key.clone(), dev.clone()));
    let pump = desk.handle();
    let sender = std::sync::Arc::new(Http::dev(sender_key.clone(), dev));
    desk.register(DEV_RELAY_URL).await.expect("register the desktop");
    sender.register(DEV_RELAY_URL).await.expect("register the sender");
    let (token, _) = mint_for_vault(&desk_key, DEV_RELAY_URL, &sender_key.verifying_key(), Utc::now(), 0).expect("token");
    let token = std::sync::Arc::new(token);
    let mailbox = mailbox_id(&desk_key.verifying_key());
    pump.set_background(true);
    let _ = desk.collect_since(DEV_RELAY_URL, 0, 32).await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let mut lats = Vec::new();
    let mut ack_ms = Vec::new();
    for r in 0..rounds {
        tokio::time::sleep(Duration::from_secs(4)).await;
        let sent = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::<Vec<u8>, Instant>::new()));
        for i in 0..12 {
            let tag = format!("ice-{r}-{i}").into_bytes();
            sent.lock().unwrap().insert(tag.clone(), Instant::now());
            let (sender, token, mailbox) = (sender.clone(), token.clone(), mailbox.clone());
            tokio::spawn(async move { sender.deposit(DEV_RELAY_URL, &mailbox, &token, &tag).await.expect("deposit") });
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let mut left = 12;
        let mut slowest = 0f64;
        while left > 0 {
            pump.wait_queued(Duration::from_secs(5)).await;
            let (msgs, _) = desk.collect_since(DEV_RELAY_URL, 0, 32).await.expect("collect");
            let now = Instant::now();
            for m in &msgs {
                if let Some(t) = sent.lock().unwrap().remove(&m.payload) {
                    let l = ms(now - t);
                    lats.push(l);
                    slowest = slowest.max(l);
                    left -= 1;
                }
            }
            let a0 = Instant::now();
            for m in msgs {
                desk.ack(DEV_RELAY_URL, &m.msg_id).await.expect("ack");
            }
            if !(a0.elapsed().is_zero()) {
                ack_ms.push(ms(a0.elapsed()));
            }
        }
        println!(r#"{{"round":{r},"slowest_of_12_ms":{slowest:.1}}}"#);
    }
    lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |p: f64| lats[((p * lats.len() as f64).ceil() as usize).max(1) - 1];
    let per_ack = ack_ms.iter().sum::<f64>() / lats.len() as f64;
    println!(
        r#"{{"summary":"ice_pump","samples":{},"median_ms":{:.1},"p90_ms":{:.1},"max_ms":{:.1},"ack_time_per_message_ms":{:.1}}}"#,
        lats.len(),
        q(0.5),
        q(0.9),
        lats[lats.len() - 1],
        per_ack
    );
}

/// Freeze every connection open at the TLS front (the stand-in's
/// `/dev/freeze`: no more bytes either way, nothing closed, as a network
/// change leaves them), then a deposit and its arrival: what the first
/// calls on dead connections cost. Each round warms the connections
/// first with one ring.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "by hand, against a local relay (see the file's doc)"]
async fn frozen_connections_through_the_pump() {
    let ctl = std::env::var("DC2_CTL").expect("DC2_CTL: the stand-in's control port");
    let n: usize = std::env::var("DC2_N").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    let dev = DevRelay::from_stack(&ctl).await.expect("the stand-in's control port");
    let (desk_key, sender_key) = (key(), key());
    let desk = Pumped::new(Http::dev(desk_key.clone(), dev.clone()));
    let pump = desk.handle();
    let sender = Http::dev(sender_key.clone(), dev);
    desk.register(DEV_RELAY_URL).await.expect("register the desktop");
    sender.register(DEV_RELAY_URL).await.expect("register the sender");
    let (token, _) = mint_for_vault(&desk_key, DEV_RELAY_URL, &sender_key.verifying_key(), Utc::now(), 0).expect("token");
    let mailbox = mailbox_id(&desk_key.verifying_key());
    pump.set_background(true);
    let _ = desk.collect_since(DEV_RELAY_URL, 0, 32).await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    // Until `tag` is collected, as the link's loop does; at most 90 s.
    async fn arrival(desk: &Pumped<Http>, pump: &vettid_device::pump::PumpHandle, tag: &[u8], t0: Instant) -> Option<Duration> {
        loop {
            pump.wait_queued(Duration::from_secs(5)).await;
            let msgs = desk.collect_since(DEV_RELAY_URL, 0, 32).await.map(|(m, _)| m).unwrap_or_default();
            let hit = msgs.iter().any(|m| m.payload == tag).then(|| t0.elapsed());
            for m in msgs {
                let _ = desk.ack(DEV_RELAY_URL, &m.msg_id).await;
            }
            if hit.is_some() {
                return hit;
            }
            if t0.elapsed() > Duration::from_secs(90) {
                return None;
            }
        }
    }
    let freeze = {
        let addr = ctl.trim_start_matches("http://").trim_end_matches('/').to_string();
        move || {
            use std::io::{Read, Write};
            let mut s = std::net::TcpStream::connect(&addr).expect("control port");
            s.write_all(b"POST /dev/freeze HTTP/1.1\r\nHost: dc2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out.rsplit("\r\n\r\n").next().unwrap_or_default().trim().to_string()
        }
    };

    let (mut deps, mut lats) = (Vec::new(), Vec::new());
    for i in 0..n {
        let warm = format!("warm-{i}");
        let t = Instant::now();
        sender.deposit(DEV_RELAY_URL, &mailbox, &token, warm.as_bytes()).await.expect("warm deposit");
        arrival(&desk, &pump, warm.as_bytes(), t).await.expect("warm ring");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let frozen = tokio::task::spawn_blocking(freeze.clone()).await.unwrap();
        let tag = format!("frozen-{i}");
        let t0 = Instant::now();
        let dep = sender.deposit(DEV_RELAY_URL, &mailbox, &token, tag.as_bytes()).await;
        let deposited = t0.elapsed();
        let lat = arrival(&desk, &pump, tag.as_bytes(), t0).await;
        println!(
            r#"{{"tag":"{tag}","frozen":{frozen},"deposit_ms":{:.1},"deposit":"{}","lat_ms":{}}}"#,
            ms(deposited),
            match &dep {
                Ok(_) => "ok".to_string(),
                Err(e) => format!("{} possibly_delivered={}", e.error, e.possibly_delivered),
            },
            lat.map_or("null".into(), |l| format!("{:.1}", ms(l)))
        );
        deps.push(ms(deposited));
        lats.push(lat.map_or(f64::INFINITY, ms));
        tokio::time::sleep(Duration::from_millis(rand::thread_rng().gen_range(2_000..5_000))).await;
    }
    deps.sort_by(|a, b| a.partial_cmp(b).unwrap());
    lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let med = |v: &Vec<f64>| v[v.len() / 2];
    println!(r#"{{"summary":"frozen","rounds":{},"deposit_median_ms":{:.1},"deposit_max_ms":{:.1},"arrival_median_ms":{:.1},"arrival_max_ms":{:.1}}}"#, n, med(&deps), deps[deps.len() - 1], med(&lats), lats[lats.len() - 1]);
}
