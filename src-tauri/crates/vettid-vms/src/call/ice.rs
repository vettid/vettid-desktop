//! The vault-signed ICE configuration of a call (VAULT-MESSAGING §10.10
//! "Vault-signed ICE configuration"; the vault's `callwire.VerifyICE`).
//!
//! ```text
//! ice_config = standard base64 of the exact bytes
//!              {"v":1,"call_id":"<id>","exp":<unix s>,"ice_servers":[{"urls":["..."],"username":"...","credential":"..."}]}
//! ice_sig    = standard base64 of Ed25519(vault ik, "vettid/vms/2/ice" || those bytes)
//! ```
//!
//! A device uses servers only from a configuration that verifies under its
//! vault's current `ik`, is in canonical form, names the call and hasn't
//! expired; from nowhere else.

use ed25519_dalek::VerifyingKey;
use zeroize::Zeroizing;

use super::{CallError, IK_SIZE, LABEL_ICE};
use crate::strict_json::{self, Builder};
use crate::suite::{ct_eq, sign};

/// The most bytes a configuration may have (as the vault's
/// `MaxICEConfig`).
pub const MAX_ICE_CONFIG: usize = 8192;
const MAX_SERVERS: usize = 8;
const MAX_URLS: usize = 4;
const MAX_URL: usize = 512;
const MAX_FIELD: usize = 512;
const MAX_CALL_ID: usize = 64;
const FORMAT: u64 = 1;

/// One server: its URLs, and its username and credential (both or
/// neither). The credential is secret: it goes to the media stack and
/// nowhere else; it is wiped when dropped and never printed.
pub struct IceServer {
    urls: Vec<String>,
    username: Option<Zeroizing<String>>,
    credential: Option<Zeroizing<String>>,
}

impl IceServer {
    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    /// The username, when the server has one (both or neither).
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref().map(String::as_str)
    }

    /// The credential, for the media stack only.
    pub fn credential(&self) -> Option<&str> {
        self.credential.as_deref().map(String::as_str)
    }
}

impl std::fmt::Debug for IceServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URLs name the servers, and the username is a TURN username:
        // neither goes to a log either.
        f.debug_struct("IceServer").field("urls", &self.urls.len()).finish_non_exhaustive()
    }
}

/// A verified configuration: only [`verify_ice`] makes one.
#[derive(Debug)]
pub struct IceConfig {
    call_id: String,
    exp: u64,
    servers: Vec<IceServer>,
}

impl IceConfig {
    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    /// Unix seconds.
    pub fn exp(&self) -> u64 {
        self.exp
    }

    pub fn servers(&self) -> &[IceServer] {
        &self.servers
    }

    /// The same configuration without the servers that carry a credential:
    /// how a device keeps a `withheld` copy (VAULT-MESSAGING §10.10, no TURN
    /// server on its side). The credentials dropped are wiped.
    pub fn without_credentials(mut self) -> IceConfig {
        self.servers.retain(|s| s.username.is_none() && s.credential.is_none());
        self
    }
}

/// A `stun:`, `stuns:`, `turn:` or `turns:` URL of at most 512 bytes, with
/// something after the scheme, and no spaces or control characters.
fn valid_url(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= MAX_URL
        && u.bytes().all(|c| c > 0x20 && c < 0x7f)
        && ["stun:", "stuns:", "turn:", "turns:"].iter().any(|s| u.len() > s.len() && u.starts_with(s))
}

/// A username or credential: at most 512 bytes, no C0 control or DEL (as
/// the vault: C1 controls pass, the field is opaque).
fn valid_field(s: &str) -> bool {
    s.len() <= MAX_FIELD && s.bytes().all(|c| c >= 0x20 && c != 0x7f)
}

/// The canonical bytes of `c` (members in the order shown, username and
/// credential only when set), or `None` if it breaks a limit. Secret: the
/// text is wiped when dropped.
fn marshal(c: &IceConfig) -> Option<Zeroizing<String>> {
    if c.call_id.is_empty() || c.call_id.len() > MAX_CALL_ID || c.exp == 0 || c.servers.len() > MAX_SERVERS {
        return None;
    }
    // Each server's text first, then the list in a buffer of its final
    // size: a buffer that grew would free a copy of a credential unwiped.
    let mut parts: Vec<Zeroizing<String>> = Vec::with_capacity(c.servers.len());
    for s in &c.servers {
        if s.urls.is_empty() || s.urls.len() > MAX_URLS || !s.urls.iter().all(|u| valid_url(u)) {
            return None;
        }
        let mut urls = String::from("[");
        for (j, u) in s.urls.iter().enumerate() {
            if j > 0 {
                urls.push(',');
            }
            strict_json::write_string(&mut urls, u);
        }
        urls.push(']');
        let mut b = Builder::new().raw("urls", &urls);
        match (&s.username, &s.credential) {
            (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() && valid_field(u) && valid_field(p) => {
                b = b.string("username", u).string("credential", p);
            }
            (None, None) => {}
            _ => return None,
        }
        parts.push(Zeroizing::new(b.finish()));
    }
    let cap = 2 + parts.iter().map(|p| p.len() + 1).sum::<usize>();
    let mut arr = Zeroizing::new(String::with_capacity(cap));
    arr.push('[');
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            arr.push(',');
        }
        arr.push_str(p);
    }
    arr.push(']');
    debug_assert!(arr.capacity() == cap || cap == 0, "the list's buffer grew");
    Some(Zeroizing::new(Builder::new().uint("v", FORMAT).string("call_id", &c.call_id).uint("exp", c.exp).raw("ice_servers", &arr).finish()))
}

/// Parse configuration bytes strictly: they must be the canonical form of
/// what they hold.
fn parse(b: &[u8]) -> Option<IceConfig> {
    if b.len() > MAX_ICE_CONFIG {
        return None;
    }
    let o = strict_json::parse_object(b).ok()?;
    if o.uint("v", FORMAT, FORMAT).ok()? != FORMAT {
        return None;
    }
    let call_id = o.string("call_id").ok()?;
    let exp = o.uint("exp", 1, 1 << 40).ok()?;
    let arr = o.array("ice_servers").ok()?;
    if arr.len() > MAX_SERVERS {
        return None;
    }
    let mut servers = Vec::with_capacity(arr.len());
    for raw in arr {
        let so = strict_json::as_object(raw, 3).ok()?;
        let urls = strict_json::as_array(so.get("urls")?).ok()?;
        if urls.len() > MAX_URLS {
            return None;
        }
        let urls = urls.into_iter().map(strict_json::as_string).collect::<Result<Vec<_>, _>>().ok()?;
        let username = so.opt_string("username").ok()?.map(Zeroizing::new);
        let credential = so.opt_string("credential").ok()?.map(Zeroizing::new);
        servers.push(IceServer { urls, username, credential });
    }
    let c = IceConfig { call_id, exp, servers };
    // Unknown members, another order, whitespace, an empty username or an
    // escape spelled differently all make other bytes, and are refused.
    let canon = marshal(&c)?;
    ct_eq(canon.as_bytes(), b).then_some(c)
}

/// Verify a call's ICE configuration (the device, §10.10): `sig` under
/// `vault_ik`, this device's own vault's current `ik` (never a key from a
/// message); then the configuration's canonical form, its `call_id` the
/// call's, and `exp` not passed at `now` (Unix seconds). `config` is the
/// decoded bytes of `ice_config`. Any failure is [`CallError::Refused`]: the
/// configuration is not used, and no server comes from anywhere else.
pub fn verify_ice(vault_ik: &[u8; IK_SIZE], config: &[u8], sig: &[u8], call_id: &str, now: u64) -> Result<IceConfig, CallError> {
    // The size first: the signature check copies the bytes (into a
    // buffer that is wiped), and nothing larger is ever accepted.
    if config.len() > MAX_ICE_CONFIG {
        return Err(CallError::Refused);
    }
    let vault = VerifyingKey::from_bytes(vault_ik).map_err(|_| CallError::Refused)?;
    sign::verify(&vault, LABEL_ICE, config, sig).map_err(|_| CallError::Refused)?;
    let c = parse(config).ok_or(CallError::Refused)?;
    if c.call_id != call_id || now >= c.exp {
        return Err(CallError::Refused);
    }
    Ok(c)
}

#[cfg(test)]
pub(super) fn marshal_for_test(c: &IceConfig) -> Option<String> {
    marshal(c).map(|s| s.to_string())
}
