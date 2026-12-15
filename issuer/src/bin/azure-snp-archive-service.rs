// SPDX-License-Identifier: Apache-2.0
//! Private AKS replay service. Only the fixed, measured Azure archive command
//! can run here. This image has no credential mounts or Kubernetes token.

#[path = "azure_archive/isolation.rs"]
mod isolation;

use ring::digest::{digest, SHA384};
use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Seek, Write},
    mem,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::Duration,
};

const SOCKET: &str = "/run/azure-replay/archive.sock";
const CLI: &str = "/opt/onb17/trusted/bin/azure-snp-authority";
const WORKER: &str = "/opt/onb17/trusted/bin/azure-snp-hardware-verifier";
const RUNTIME: &str = "/opt/onb17/runtime.sha384";
const UID: u32 = 18310;
const ROLES: [u32; 3] = [18301, 18302, 18305];
const MAGIC: &[u8] = b"AKSRPL01";
const INPUTS: [usize; 4] = [512 << 10, 16 << 10, 4096, 16 << 20];

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("unapproved archive request"))
    }
}

fn hash(data: &[u8]) -> String {
    digest(&SHA384, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn runtime(pin: &str) -> io::Result<String> {
    let manifest = fs::read_to_string(RUNTIME)?;
    require(hash(manifest.as_bytes()) == pin)?;
    let mut expected = vec![
        CLI,
        WORKER,
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/x86_64-linux-gnu/libm.so.6",
        "/lib/x86_64-linux-gnu/libtss2-mu.so.0",
        "/lib/x86_64-linux-gnu/libgcc_s.so.1",
    ];
    let mut worker = None;
    for line in manifest.lines() {
        let (value, relative) = line
            .split_once("  ")
            .ok_or_else(|| io::Error::other("invalid runtime inventory"))?;
        let path = format!("/{relative}");
        require(expected.contains(&path.as_str()))?;
        expected.retain(|p| *p != path);
        let meta = fs::symlink_metadata(&path)?;
        require(
            meta.is_file()
                && meta.len() <= 128 << 20
                && meta.mode() & 0o022 == 0
                && hash(&fs::read(&path)?) == value,
        )?;
        if path == WORKER {
            worker = Some(value.to_owned());
        }
    }
    require(expected.is_empty())?;
    worker.ok_or_else(|| io::Error::other("missing worker"))
}

fn sealed(bytes: &[u8]) -> io::Result<File> {
    // SAFETY: the named memfd has no filesystem path. Only this process owns
    // the returned descriptor until the read-only snapshot is inherited.
    let fd = unsafe {
        libc::memfd_create(
            c"azure-replay-input".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is fresh and has not been wrapped by any other owner.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(bytes)?;
    file.rewind()?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: file owns the opened fd. The kernel copies integer arguments.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0
        || unsafe { libc::fcntl(fd, libc::F_GET_SEALS) } != seals
    {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn read_packet(input: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let n = u32::from_be_bytes(header) as usize;
    require((1..=limit).contains(&n))?;
    let mut buf = vec![0; n];
    input.read_exact(&mut buf)?;
    Ok(buf)
}

fn execute(input: &mut impl Read, worker: &str) -> io::Result<(u8, Vec<u8>)> {
    let mut files = Vec::new();
    for (i, limit) in INPUTS.into_iter().enumerate() {
        let data = read_packet(input, limit)?;
        if i == 0 {
            let cfg: serde_json::Value = serde_json::from_slice(&data)?;
            require(cfg["worker_path"] == WORKER && cfg["worker_sha384"] == worker)?;
        }
        files.push(sealed(&data)?);
    }
    require(input.read(&mut [0u8; 1])? == 0)?;
    let fds: Vec<_> = files.iter().map(File::as_raw_fd).collect();
    let mut cmd = Command::new(CLI);
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .arg("replay-archive");
    for fd in &fds {
        cmd.arg(format!("/proc/self/fd/{fd}"));
    }
    // SAFETY: the only post-fork changes are async-signal-safe descriptor
    // operations. Parent descriptors retain CLOEXEC, including both sockets.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let result = cmd.output()?;
    match result.status.code() {
        Some(0) if (1..=8192).contains(&result.stdout.len()) => Ok((0, result.stdout)),
        Some(1) => Ok((1, Vec::new())),
        _ => Err(io::Error::other("offline verifier unavailable")),
    }
}

fn peer(socket: &UnixStream) -> io::Result<u32> {
    let mut info = mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the kernel receives the full uninitialized ucred as a write
    // buffer. Read the result only on success and after validating its length.
    unsafe {
        if libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            info.as_mut_ptr().cast(),
            &mut len,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        require(len as usize == mem::size_of::<libc::ucred>())?;
        Ok(info.assume_init().uid)
    }
}

fn reply(mut socket: UnixStream, uid: u32, worker: &str, pin: &str) -> io::Result<()> {
    require(peer(&socket)? == uid)?;
    socket.set_read_timeout(Some(Duration::from_secs(8)))?;
    socket.set_write_timeout(Some(Duration::from_secs(8)))?;
    let mut header = [0u8; 9];
    socket.read_exact(&mut header)?;
    require(&header[..8] == MAGIC)?;
    let mut commitment = [0u8; 96];
    socket.read_exact(&mut commitment)?;
    require(commitment == pin.as_bytes())?;
    let (status, body) = match header[8] {
        b'P' => {
            require(socket.read(&mut [0u8; 1])? == 0)?;
            (0, pin.as_bytes().to_vec())
        }
        b'V' => execute(&mut socket, worker).unwrap_or((2, Vec::new())),
        _ => return Err(io::Error::other("unknown archive operation")),
    };
    socket.write_all(&[status])?;
    socket.write_all(&(body.len() as u32).to_be_bytes())?;
    socket.write_all(&body)
}

extern "C" fn timeout(_: libc::c_int) {
    // SAFETY: _exit is async-signal-safe. A timed out request has no reply.
    unsafe { libc::_exit(124) }
}

fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [client, pin] = args.as_slice() else {
        return Err(io::Error::other("invalid profile"));
    };
    let uid = client
        .parse::<u32>()
        .map_err(|_| io::Error::other("invalid service UID"))?;
    // SAFETY: identity and descriptor checks run before threads or listeners.
    require(
        ROLES.contains(&uid)
            && unsafe { libc::geteuid() } == UID
            && unsafe { libc::getegid() } == uid,
    )?;
    require(
        !Path::new("/var/run/secrets").exists()
            && std::env::vars_os().all(|(k, _)| !k.as_encoded_bytes().starts_with(b"AZURE_")),
    )?;
    // SAFETY: this standalone binary only consumes its arguments. It doesn't
    // take inherited descriptors or socket-activation handles.
    require(unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } == 0)?;
    let worker = runtime(pin)?;
    match fs::symlink_metadata(SOCKET) {
        Ok(meta) => {
            require(meta.uid() == UID && meta.file_type().is_socket())?;
            fs::remove_file(SOCKET)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, Permissions::from_mode(0o660))?;
    // PID 1 needs an explicit handler, even for a terminating signal.
    // SAFETY: the handler has the required C ABI and remains valid until exit.
    require(
        unsafe { libc::signal(libc::SIGALRM, timeout as *const () as libc::sighandler_t) }
            != libc::SIG_ERR,
    )?;
    isolation::install()?;
    loop {
        let (socket, _) = listener.accept()?;
        // SAFETY: this single-threaded PID 1 has no other alarm users. Kubernetes
        // restarts a stalled container. A disconnected request is never a verdict.
        unsafe {
            libc::alarm(86);
        }
        let _ = reply(socket, uid, &worker, pin);
        unsafe {
            libc::alarm(0);
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("Azure archive sandbox unavailable");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn immutable_inputs() {
        let mut file = sealed(b"fixed").unwrap();
        assert!(file.write_all(b"changed").is_err());
        assert!(file.set_len(1).is_err());
    }

    #[test]
    fn short_or_oversized_inputs_are_refused() {
        for raw in [&[][..], &[0, 0, 0, 0], &[0, 0, 0, 4, 1], &[255; 4]] {
            assert!(read_packet(&mut &raw[..], 4).is_err());
        }
    }

    #[test]
    fn configuration_cannot_select_another_worker() {
        let mut raw = Vec::new();
        let cfg = br#"{"worker_path":"/tmp/foreign","worker_sha384":"invalid"}"#;
        raw.extend_from_slice(&(cfg.len() as u32).to_be_bytes());
        raw.extend_from_slice(cfg);
        assert!(execute(&mut raw.as_slice(), "invalid").is_err());
    }
}
