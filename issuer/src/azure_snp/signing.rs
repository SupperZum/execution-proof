// SPDX-License-Identifier: Apache-2.0
//! Ed25519 signing using a pinned public key and a private OpenSSH agent socket.
use crate::Error;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::Deserialize;
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Duration,
};

const ALGORITHM: &[u8] = b"ssh-ed25519";
pub const MAX_MESSAGE: usize = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    socket: PathBuf,
    pub public_key: [u8; 32],
}

fn field(output: &mut Vec<u8>, data: &[u8]) {
    output.extend_from_slice(&(data.len() as u32).to_be_bytes());
    output.extend_from_slice(data);
}

impl Agent {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let mut raw = Vec::new();
        File::open(path)
            .and_then(|f| f.take(4097).read_to_end(&mut raw))
            .map_err(|_| Error::InvalidConfiguration)?;
        let cfg: Self = serde_json::from_slice(&raw).map_err(|_| Error::InvalidConfiguration)?;
        if raw.len() > 4096 || !cfg.socket.is_absolute() || cfg.public_key == [0; 32] {
            return Err(Error::InvalidConfiguration);
        }
        Ok(cfg)
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        if message.is_empty() || message.len() > MAX_MESSAGE {
            return Err(Error::InvalidRequest);
        }
        let mut key = Vec::new();
        field(&mut key, ALGORITHM);
        field(&mut key, &self.public_key);
        let mut request = vec![13]; // SSH_AGENTC_SIGN_REQUEST
        field(&mut request, &key);
        field(&mut request, message);
        request.extend_from_slice(&0u32.to_be_bytes());
        let mut stream =
            UnixStream::connect(&self.socket).map_err(|_| Error::InvalidConfiguration)?;
        let timeout = Some(Duration::from_secs(5));
        let mut length = [0; 4];
        stream
            .set_read_timeout(timeout)
            .and_then(|_| stream.set_write_timeout(timeout))
            .and_then(|_| stream.write_all(&(request.len() as u32).to_be_bytes()))
            .and_then(|_| stream.write_all(&request))
            .and_then(|_| stream.read_exact(&mut length))
            .map_err(|_| Error::InvalidRequest)?;
        // SSH_AGENT_SIGN_RESPONSE wraps the algorithm name and a 64-byte signature.
        let mut header = vec![14];
        header.extend_from_slice(&83u32.to_be_bytes());
        field(&mut header, ALGORITHM);
        header.extend_from_slice(&64u32.to_be_bytes());
        let mut body = [0u8; 88];
        if u32::from_be_bytes(length) as usize != body.len()
            || stream.read_exact(&mut body).is_err()
            || !body.starts_with(&header)
        {
            return Err(Error::InvalidRequest);
        }
        let signature = &body[header.len()..];
        UnparsedPublicKey::new(&ED25519, &self.public_key)
            .verify(message, signature)
            .map_err(|_| Error::InvalidRequest)?;
        Ok(signature.to_vec())
    }
}

pub enum SigningKey {
    Local(Ed25519KeyPair),
    Agent(Agent),
}

impl From<Ed25519KeyPair> for SigningKey {
    fn from(key: Ed25519KeyPair) -> Self {
        Self::Local(key)
    }
}

impl SigningKey {
    pub fn public_key(&self) -> &[u8] {
        match self {
            Self::Local(key) => key.public_key().as_ref(),
            Self::Agent(agent) => &agent.public_key,
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Local(key) => Ok(key.sign(message).as_ref().to_vec()),
            Self::Agent(agent) => agent.sign(message),
        }
    }
}
