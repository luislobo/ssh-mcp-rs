//! SSH client handler implementation
//!
//! Implements the `russh::client::Handler` trait to handle SSH connection events.

use std::path::{Path, PathBuf};

use russh::keys::known_hosts::{learn_known_hosts, learn_known_hosts_path};
use russh::keys::{Error as HostKeyError, check_known_hosts, check_known_hosts_path};
use tracing::{debug, info, warn};

use super::config::HostKeyVerificationMode;

/// SSH client handler for russh
///
/// This handler is used by russh to process SSH events such as server key
/// verification.
#[derive(Debug, Clone)]
pub struct SshHandler {
    host: String,
    port: u16,
    host_key_verification: HostKeyVerificationMode,
    known_hosts_path: Option<PathBuf>,
}

impl SshHandler {
    /// Create a new SSH handler
    pub fn new(
        host: impl Into<String>,
        port: u16,
        host_key_verification: HostKeyVerificationMode,
        known_hosts_path: Option<PathBuf>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            host_key_verification,
            known_hosts_path,
        }
    }

    fn known_hosts_path_display(&self) -> String {
        self.known_hosts_path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "~/.ssh/known_hosts".to_string())
    }

    fn check_known_host(
        &self,
        server_public_key: &russh::keys::PublicKey,
    ) -> Result<bool, HostKeyError> {
        match self.known_hosts_path.as_ref() {
            Some(path) => {
                check_known_hosts_path(&self.host, self.port, server_public_key, Path::new(path))
            }
            None => check_known_hosts(&self.host, self.port, server_public_key),
        }
    }

    fn learn_known_host(
        &self,
        server_public_key: &russh::keys::PublicKey,
    ) -> Result<(), HostKeyError> {
        match self.known_hosts_path.as_ref() {
            Some(path) => {
                learn_known_hosts_path(&self.host, self.port, server_public_key, Path::new(path))
            }
            None => learn_known_hosts(&self.host, self.port, server_public_key),
        }
    }

    fn verify_server_key(
        &self,
        server_public_key: &russh::keys::PublicKey,
    ) -> Result<(), anyhow::Error> {
        match self.host_key_verification {
            HostKeyVerificationMode::Off => {
                warn!(
                    "Host key verification is disabled for {}:{}",
                    self.host, self.port
                );
                Ok(())
            }
            HostKeyVerificationMode::Strict => match self.check_known_host(server_public_key) {
                Ok(true) => {
                    debug!(
                        "Host key verification passed for {}:{} using {}",
                        self.host,
                        self.port,
                        self.known_hosts_path_display()
                    );
                    Ok(())
                }
                Ok(false) => Err(anyhow::anyhow!(
                    "Host key verification failed for {}:{}: key not present in {}",
                    self.host,
                    self.port,
                    self.known_hosts_path_display()
                )),
                Err(err) => Err(anyhow::anyhow!(
                    "Host key verification failed for {}:{} using {}: {}",
                    self.host,
                    self.port,
                    self.known_hosts_path_display(),
                    err
                )),
            },
            HostKeyVerificationMode::AcceptNew => match self.check_known_host(server_public_key) {
                Ok(true) => {
                    debug!(
                        "Host key verification passed for {}:{} using {}",
                        self.host,
                        self.port,
                        self.known_hosts_path_display()
                    );
                    Ok(())
                }
                Ok(false) => {
                    self.learn_known_host(server_public_key).map_err(|err| {
                        anyhow::anyhow!(
                            "Host key verification failed for {}:{}: unable to learn key in {}: {}",
                            self.host,
                            self.port,
                            self.known_hosts_path_display(),
                            err
                        )
                    })?;

                    info!(
                        "Learned new host key for {}:{} in {}",
                        self.host,
                        self.port,
                        self.known_hosts_path_display()
                    );
                    Ok(())
                }
                Err(HostKeyError::KeyChanged { line }) => Err(anyhow::anyhow!(
                    "Host key verification failed for {}:{}: key changed at line {} in {}",
                    self.host,
                    self.port,
                    line,
                    self.known_hosts_path_display()
                )),
                Err(err) => Err(anyhow::anyhow!(
                    "Host key verification failed for {}:{} using {}: {}",
                    self.host,
                    self.port,
                    self.known_hosts_path_display(),
                    err
                )),
            },
        }
    }
}

impl Default for SshHandler {
    fn default() -> Self {
        Self::new("", 22, HostKeyVerificationMode::Strict, None)
    }
}

impl russh::client::Handler for SshHandler {
    type Error = anyhow::Error;

    /// Verify the server's host key
    ///
    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKey,
    ) -> Result<bool, Self::Error> {
        self.verify_server_key(server_public_key)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::known_hosts::learn_known_hosts_path;
    use russh::keys::{check_known_hosts_path, parse_public_key_base64};

    #[test]
    fn test_handler_creation() {
        let handler = SshHandler::new("localhost", 22, HostKeyVerificationMode::Strict, None);
        assert!(format!("{:?}", handler).contains("SshHandler"));
    }

    #[test]
    fn test_handler_default() {
        let _handler: SshHandler = Default::default();
    }

    fn test_pubkey_1() -> russh::keys::PublicKey {
        parse_public_key_base64(
            "AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ",
        )
        .expect("valid test key 1")
    }

    fn test_pubkey_2() -> russh::keys::PublicKey {
        parse_public_key_base64(
            "AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X",
        )
        .expect("valid test key 2")
    }

    #[test]
    fn test_strict_mode_accepts_known_host() {
        let temp = tempfile::tempdir().expect("tempdir");
        let known_hosts = temp.path().join("known_hosts");
        let key = test_pubkey_1();
        learn_known_hosts_path("example.com", 22, &key, &known_hosts).expect("learn key");

        let handler = SshHandler::new(
            "example.com",
            22,
            HostKeyVerificationMode::Strict,
            Some(known_hosts),
        );

        assert!(handler.verify_server_key(&key).is_ok());
    }

    #[test]
    fn test_strict_mode_rejects_unknown_host() {
        let temp = tempfile::tempdir().expect("tempdir");
        let known_hosts = temp.path().join("known_hosts");
        let key = test_pubkey_1();

        let handler = SshHandler::new(
            "example.com",
            22,
            HostKeyVerificationMode::Strict,
            Some(known_hosts),
        );

        let err = handler
            .verify_server_key(&key)
            .expect_err("strict mode should reject unknown hosts")
            .to_string();
        assert!(err.contains("key not present"));
    }

    #[test]
    fn test_accept_new_mode_learns_new_host() {
        let temp = tempfile::tempdir().expect("tempdir");
        let known_hosts = temp.path().join("known_hosts");
        let key = test_pubkey_1();

        let handler = SshHandler::new(
            "example.com",
            2200,
            HostKeyVerificationMode::AcceptNew,
            Some(known_hosts.clone()),
        );

        assert!(handler.verify_server_key(&key).is_ok());
        assert!(
            check_known_hosts_path("example.com", 2200, &key, &known_hosts)
                .expect("check known_hosts")
        );
    }

    #[test]
    fn test_accept_new_mode_rejects_changed_key() {
        let temp = tempfile::tempdir().expect("tempdir");
        let known_hosts = temp.path().join("known_hosts");
        let key_1 = test_pubkey_1();
        let key_2 = test_pubkey_2();
        learn_known_hosts_path("example.com", 22, &key_1, &known_hosts).expect("learn key");

        let handler = SshHandler::new(
            "example.com",
            22,
            HostKeyVerificationMode::AcceptNew,
            Some(known_hosts),
        );

        let err = handler
            .verify_server_key(&key_2)
            .expect_err("changed key should be rejected")
            .to_string();
        assert!(err.contains("key changed"));
    }

    #[test]
    fn test_off_mode_accepts_unknown_host() {
        let temp = tempfile::tempdir().expect("tempdir");
        let known_hosts = temp.path().join("known_hosts");
        let key = test_pubkey_1();

        let handler = SshHandler::new(
            "example.com",
            22,
            HostKeyVerificationMode::Off,
            Some(known_hosts),
        );

        assert!(handler.verify_server_key(&key).is_ok());
    }
}
