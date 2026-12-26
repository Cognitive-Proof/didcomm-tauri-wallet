//! A network that fails, for tests.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Passes bytes on, on its connections, until one is to die. Then it drops what comes on it and keeps it open: so does a
/// network that lost a connection without telling its ends.
pub struct Proxy {
    pub addr: SocketAddr,
    opened: Arc<AtomicUsize>,
    /// The first connections, as many as this, are dead.
    dead: Arc<AtomicUsize>,
}

impl Proxy {
    pub async fn to(to: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = Self { addr: listener.local_addr().unwrap(), opened: Default::default(), dead: Default::default() };
        let (opened, dead) = (proxy.opened.clone(), proxy.dead.clone());
        tokio::spawn(async move {
            while let Ok((near, _)) = listener.accept().await {
                let number = opened.fetch_add(1, Ordering::SeqCst);
                let far = TcpStream::connect(to).await.unwrap();
                let ((near_read, near_write), (far_read, far_write)) = (near.into_split(), far.into_split());
                for (mut read, mut write) in [(near_read, far_write), (far_read, near_write)] {
                    let dead = dead.clone();
                    let is_dead = move || number < dead.load(Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut buffer = vec![0; 65536];
                        loop {
                            match read.read(&mut buffer).await {
                                Ok(0) | Err(_) if is_dead() => std::future::pending().await,
                                Ok(0) | Err(_) => break,
                                Ok(_) if is_dead() => {}
                                Ok(n) if write.write_all(&buffer[..n]).await.is_err() => break,
                                Ok(_) => {}
                            }
                        }
                    });
                }
            }
        });
        proxy
    }

    /// How many connections were opened so far.
    pub fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    /// Let the first `count` connections die. Others go on working.
    pub fn kill_first(&self, count: usize) {
        self.dead.store(count, Ordering::SeqCst);
    }
}
