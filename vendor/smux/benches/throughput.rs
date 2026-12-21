use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use smux::{Config, Session};
use std::{future::Future, hint::black_box, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// Match Go benchmark: 128KB chunks
const CHUNK_SIZE: usize = 128 * 1024; // 128KB to match Go benchmark

async fn create_tcp_session_pair() -> (Arc<Session>, Arc<Session>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let config = benchmark_config();
        Session::server(stream, config).await.unwrap()
    });

    let client_stream = TcpStream::connect(addr).await.unwrap();
    let config = benchmark_config();
    let client_session = Session::client(client_stream, config).await.unwrap();
    let server_session = server_handle.await.unwrap();

    (Arc::new(client_session), Arc::new(server_session))
}

async fn create_memory_session_pair() -> (Arc<Session>, Arc<Session>) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let client = Session::client(client, benchmark_config()).await.unwrap();
    let server = Session::server(server, benchmark_config()).await.unwrap();
    (Arc::new(client), Arc::new(server))
}

// Match the application's SMUX protocol and frame/receive limits.
fn benchmark_config() -> Config {
    Config {
        version: 2,
        max_frame_size: 32 * 1024,
        max_receive_buffer: 4 * 1024 * 1024,
        max_stream_buffer: 1024 * 1024,
        ..Config::default()
    }
}

// Create TCP connection pair for benchmarking
async fn create_tcp_connection_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        stream
    });

    let client_stream = TcpStream::connect(addr).await.unwrap();
    let server_stream = server_handle.await.unwrap();

    (client_stream, server_stream)
}

async fn run_benchmark_routine<R, W>(
    mut reader: R,
    mut writer: W,
    write_buf: Vec<u8>,
    read_buf: Vec<u8>,
    n: usize,
) -> u64
where
    R: AsyncReadExt + Send + Unpin + 'static,
    W: AsyncWriteExt + Send + Unpin + 'static,
{
    let reader_handle = tokio::spawn(async move {
        let mut read_buf = read_buf;
        let mut total_read = 0;
        while total_read < CHUNK_SIZE * n {
            match reader.read(&mut read_buf).await {
                Ok(0) => panic!("premature EOF after {total_read} bytes"),
                Ok(bytes_read) => {
                    assert!(
                        read_buf[..bytes_read].iter().all(|byte| *byte == 42),
                        "corrupt benchmark payload"
                    );
                    total_read += bytes_read;
                }
                Err(error) => panic!("benchmark read failed: {error}"),
            }
        }
        total_read as u64
    });

    let writer_handle = tokio::spawn(async move {
        for _i in 0..n {
            writer.write_all(&write_buf).await.unwrap();
        }
        writer.flush().await.unwrap();
        CHUNK_SIZE as u64 * n as u64
    });

    let (received, sent) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(reader_handle, writer_handle)
    })
    .await
    .expect("benchmark transfer timed out");
    let received = received.unwrap();
    assert_eq!(
        received,
        sent.unwrap(),
        "benchmark credited unreceived bytes"
    );
    received
}

async fn run_smux_benchmark(
    mut server_stream: smux::Stream,
    mut client_stream: smux::Stream,
    write_buf: Vec<u8>,
    read_buf: Vec<u8>,
    n: usize,
) -> u64 {
    let reader_handle = tokio::spawn(async move {
        let mut read_buf = read_buf;
        let mut total_read = 0;
        while total_read < CHUNK_SIZE * n {
            match server_stream.read(&mut read_buf).await {
                Ok(0) => panic!("premature EOF after {total_read} bytes"),
                Ok(bytes_read) => {
                    assert!(
                        read_buf[..bytes_read].iter().all(|byte| *byte == 42),
                        "corrupt benchmark payload"
                    );
                    total_read += bytes_read;
                }
                Err(error) => panic!("benchmark read failed: {error}"),
            }
        }
        total_read as u64
    });

    let writer_handle = tokio::spawn(async move {
        for _i in 0..n {
            client_stream.write_all(&write_buf).await.unwrap();
        }
        client_stream.flush().await.unwrap();
        client_stream.close().await.unwrap();
        CHUNK_SIZE as u64 * n as u64
    });

    let (received, sent) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(reader_handle, writer_handle)
    })
    .await
    .expect("benchmark transfer timed out");
    let received = received.unwrap();
    assert_eq!(
        received,
        sent.unwrap(),
        "benchmark credited unreceived bytes"
    );
    received
}

fn bench_conn_smux(c: &mut Criterion) {
    bench_smux(c, "smux", create_tcp_session_pair);
}

fn bench_conn_smux_memory(c: &mut Criterion) {
    bench_smux(c, "smux_memory", create_memory_session_pair);
}

fn bench_smux<F, Fut>(c: &mut Criterion, name: &str, create_pair: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = (Arc<Session>, Arc<Session>)>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut group = c.benchmark_group(name);
    let n = 10000;

    group.sample_size(10);
    group.measurement_time(std::time::Duration::from_secs(10));
    group.throughput(Throughput::Bytes((CHUNK_SIZE as u64) * n as u64));

    group.bench_function("BenchmarkConnSmux", |b| {
        // Setup inside the matched benchmark: filtering the memory variant must
        // not open TCP listeners belonging to the other variant.
        let (client_session, server_session) = rt.block_on(create_pair());
        b.iter_batched(
            || {
                rt.block_on(async {
                    let client_stream = client_session.clone().open_stream().await.unwrap();
                    let server_stream = server_session.clone().accept_stream().await.unwrap();
                    let write_buf = vec![42u8; CHUNK_SIZE];
                    let read_buf = vec![0u8; CHUNK_SIZE];
                    (client_stream, server_stream, write_buf, read_buf)
                })
            },
            |(client_stream, server_stream, write_buf, read_buf)| {
                rt.block_on(async {
                    let result =
                        run_smux_benchmark(server_stream, client_stream, write_buf, read_buf, n)
                            .await;
                    black_box(result)
                })
            },
            criterion::BatchSize::SmallInput,
        )
    });

    group.finish();
}

fn bench_conn_tcp(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut group = c.benchmark_group("raw_tcp");
    let n = 10000;

    group.sample_size(10);
    group.measurement_time(std::time::Duration::from_secs(10));
    group.throughput(Throughput::Bytes((CHUNK_SIZE as u64) * n as u64));

    group.bench_function("BenchmarkConnTCP", |b| {
        b.iter_batched(
            || {
                let (stream1, stream2) = rt.block_on(create_tcp_connection_pair());
                let write_buf = vec![42u8; CHUNK_SIZE];
                let read_buf = vec![0u8; CHUNK_SIZE];
                (stream1, stream2, write_buf, read_buf)
            },
            |(client_stream, server_stream, write_buf, read_buf)| {
                rt.block_on(async {
                    let result =
                        run_benchmark_routine(server_stream, client_stream, write_buf, read_buf, n)
                            .await;
                    black_box(result)
                })
            },
            criterion::BatchSize::SmallInput,
        )
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_conn_smux,
    bench_conn_smux_memory,
    bench_conn_tcp
);
criterion_main!(benches);
