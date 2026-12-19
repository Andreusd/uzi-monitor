use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_FAILED_ATTEMPTS: u32 = 5;
const LOCKOUT_SECS: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAuth {
    pin: String,
    token: String,
}

#[derive(Debug)]
struct RateLimitState {
    failures: u32,
    locked_until: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PairResult {
    Ok(String),
    InvalidPin,
    LockedOut { retry_after_secs: u64 },
}

pub struct AuthManager {
    path: PathBuf,
    inner: Mutex<(StoredAuth, RateLimitState)>,
}

impl AuthManager {
    pub fn default_path() -> PathBuf {
        crate::config::Config::config_dir().join("auth.json")
    }

    pub fn load_or_create() -> Result<Self> {
        let path = Self::default_path();
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            if let Ok(stored) = serde_json::from_str::<StoredAuth>(&raw) {
                if stored.pin.len() == 6 && stored.token.len() >= 32 {
                    return Ok(Self {
                        path,
                        inner: Mutex::new((
                            stored,
                            RateLimitState {
                                failures: 0,
                                locked_until: None,
                            },
                        )),
                    });
                }
            }
        }

        let fresh = StoredAuth {
            pin: generate_pin()?,
            token: generate_token()?,
        };
        write_secret_file(&path, &fresh)?;
        Ok(Self {
            path,
            inner: Mutex::new((
                fresh,
                RateLimitState {
                    failures: 0,
                    locked_until: None,
                },
            )),
        })
    }

    pub fn pin(&self) -> String {
        self.inner
            .lock()
            .map(|g| g.0.pin.clone())
            .unwrap_or_default()
    }

    pub fn verify_token(&self, candidate: &str) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        ct_eq(guard.0.token.as_bytes(), candidate.as_bytes())
    }

    pub fn pair_with_pin(&self, candidate_pin: &str) -> PairResult {
        let mut guard = self.inner.lock().unwrap();
        let now = Instant::now();

        if let Some(until) = guard.1.locked_until {
            if now < until {
                let rem = until.saturating_duration_since(now).as_secs().max(1);
                return PairResult::LockedOut {
                    retry_after_secs: rem,
                };
            }
            guard.1.locked_until = None;
            guard.1.failures = 0;
        }

        let trimmed = candidate_pin.trim();
        if ct_eq(guard.0.pin.as_bytes(), trimmed.as_bytes()) {
            guard.1.failures = 0;
            guard.1.locked_until = None;
            return PairResult::Ok(guard.0.token.clone());
        }

        guard.1.failures += 1;
        if guard.1.failures >= MAX_FAILED_ATTEMPTS {
            guard.1.locked_until = Some(now + Duration::from_secs(LOCKOUT_SECS));
            return PairResult::LockedOut {
                retry_after_secs: LOCKOUT_SECS,
            };
        }
        PairResult::InvalidPin
    }

    /// Rotates both PIN and session token, revoking all previously paired devices.
    pub fn rotate(&self) -> Result<String> {
        let fresh = StoredAuth {
            pin: generate_pin()?,
            token: generate_token()?,
        };
        write_secret_file(&self.path, &fresh)?;
        let new_pin = fresh.pin.clone();
        let mut guard = self.inner.lock().unwrap();
        guard.0 = fresh;
        guard.1 = RateLimitState {
            failures: 0,
            locked_until: None,
        };
        Ok(new_pin)
    }
}

fn write_secret_file(path: &PathBuf, data: &StoredAuth) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(data)?;
    fs::write(path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn generate_pin() -> Result<String> {
    let mut bytes = [0u8; 4];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow::anyhow!("CSPRNG error: {e}"))?;
    let val = u32::from_be_bytes(bytes) % 1_000_000;
    Ok(format!("{val:06}"))
}

fn generate_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow::anyhow!("CSPRNG error: {e}"))?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_rate_limits_and_token_verifies() {
        let auth = AuthManager {
            path: PathBuf::from("/tmp/uzimonitor_auth_test_unused.json"),
            inner: Mutex::new((
                StoredAuth {
                    pin: "123456".into(),
                    token: "abcdef0123456789abcdef0123456789".into(),
                },
                RateLimitState {
                    failures: 0,
                    locked_until: None,
                },
            )),
        };

        assert!(auth.verify_token("abcdef0123456789abcdef0123456789"));
        assert!(!auth.verify_token("wrong"));

        for _ in 0..4 {
            assert_eq!(auth.pair_with_pin("000000"), PairResult::InvalidPin);
        }
        assert!(matches!(
            auth.pair_with_pin("000000"),
            PairResult::LockedOut { .. }
        ));
        assert!(matches!(
            auth.pair_with_pin("123456"),
            PairResult::LockedOut { .. }
        ));
    }
}
