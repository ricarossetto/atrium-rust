//! Limites de conexão do servidor HTTP: teto de conexões simultâneas, prazo de
//! cabeçalhos, prazo de ociosidade e prazo de leitura do corpo.
//!
//! `axum::serve` não expõe o `header_read_timeout` do hyper, e declarar o hyper
//! como dependência direta mudaria o `Cargo.lock`. O prazo de cabeçalhos é então
//! aplicado no socket ([`LimitedIo`]), com ajuda de um middleware que avisa quando
//! a requisição chegou ao roteador (cabeçalhos completos) e quando a resposta saiu:
//!
//! - conexão nova, ou primeiro byte de uma nova requisição: `header_read_timeout`
//!   para completar os cabeçalhos, sem renovação a cada byte;
//! - requisição em andamento: sem prazo de socket (o corpo tem o seu, com `408`);
//! - resposta em envio ou conexão ociosa: `idle_timeout`, renovado a cada escrita.
//!
//! Vencido o prazo, o socket falha com `TimedOut`, a conexão fecha e a vaga volta.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use axum::Router;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

/// Teto de conexões simultâneas. As excedentes aguardam na fila do sistema.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 256;
/// Prazo para receber todos os cabeçalhos de uma requisição.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Prazo para receber todo o corpo de uma requisição (`408` ao vencer).
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Prazo de conexão sem atividade entre requisições.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Limites aplicados por [`serve_with_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpLimits {
    /// Conexões simultâneas (mínimo 1).
    pub max_connections: usize,
    /// Prazo dos cabeçalhos.
    pub header_read_timeout: Duration,
    /// Prazo do corpo.
    pub body_read_timeout: Duration,
    /// Prazo de ociosidade.
    pub idle_timeout: Duration,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_CONCURRENT_CONNECTIONS,
            header_read_timeout: HEADER_READ_TIMEOUT,
            body_read_timeout: BODY_READ_TIMEOUT,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

/// Prazo do corpo anexado à requisição; ausente, vale [`BODY_READ_TIMEOUT`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct BodyReadTimeout(pub(crate) Duration);

#[derive(Debug)]
struct Phase {
    /// Instante em que o socket falha; `None` com requisição em andamento.
    deadline: Option<Instant>,
    /// Os cabeçalhos já começaram a chegar: o prazo não se renova mais.
    head_started: bool,
    /// Tarefa da conexão, parada em leitura ou escrita sem prazo. O hyper não
    /// repete uma leitura já pendente quando a resposta termina, então é preciso
    /// acordá-la para que o prazo de ociosidade seja agendado.
    parked: Option<Waker>,
}

/// Estado de uma conexão, partilhado entre o socket e o middleware.
#[derive(Debug, Clone)]
struct Connection {
    peer: SocketAddr,
    limits: HttpLimits,
    phase: Arc<Mutex<Phase>>,
}

impl Connection {
    fn accepted(peer: SocketAddr, limits: HttpLimits) -> Self {
        Self {
            peer,
            limits,
            phase: Arc::new(Mutex::new(Phase {
                deadline: Some(Instant::now() + limits.header_read_timeout),
                head_started: true,
                parked: None,
            })),
        }
    }

    fn phase(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn request_started(&self) {
        *self.phase() = Phase {
            deadline: None,
            head_started: false,
            parked: None,
        };
    }

    fn response_ready(&self) {
        let parked = {
            let mut phase = self.phase();
            phase.deadline = Some(Instant::now() + self.limits.idle_timeout);
            phase.head_started = false;
            phase.parked.take()
        };
        if let Some(waker) = parked {
            waker.wake();
        }
    }

    fn bytes_read(&self) {
        let mut phase = self.phase();
        if phase.deadline.is_some() && !phase.head_started {
            phase.head_started = true;
            phase.deadline = Some(Instant::now() + self.limits.header_read_timeout);
        }
    }

    fn bytes_written(&self) {
        let mut phase = self.phase();
        if phase.deadline.is_some() && !phase.head_started {
            phase.deadline = Some(Instant::now() + self.limits.idle_timeout);
        }
    }
}

/// Socket com prazo e com a vaga da conexão, devolvida ao ser descartado.
struct LimitedIo {
    stream: TcpStream,
    connection: Connection,
    sleep: Pin<Box<Sleep>>,
    _permit: OwnedSemaphorePermit,
}

impl LimitedIo {
    /// `Ready` quando o prazo corrente venceu; senão agenda o despertar.
    fn poll_expired(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        let deadline = {
            let mut phase = self.connection.phase();
            let Some(deadline) = phase.deadline else {
                phase.parked = Some(cx.waker().clone());
                return Poll::Pending;
            };
            deadline
        };
        if self.sleep.deadline() != deadline {
            self.sleep.as_mut().reset(deadline);
        }
        self.sleep
            .as_mut()
            .poll(cx)
            .map(|()| io::Error::from(io::ErrorKind::TimedOut))
    }

    fn after_write(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        match result {
            Poll::Pending => self.poll_expired(cx).map(Err),
            Poll::Ready(result) => {
                if matches!(result, Ok(written) if written > 0) {
                    self.connection.bytes_written();
                }
                Poll::Ready(result)
            }
        }
    }
}

impl AsyncRead for LimitedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.stream).poll_read(cx, buf) {
            Poll::Pending => this.poll_expired(cx).map(Err),
            Poll::Ready(result) => {
                if buf.filled().len() > before {
                    this.connection.bytes_read();
                }
                Poll::Ready(result)
            }
        }
    }
}

impl AsyncWrite for LimitedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.after_write(cx, result)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.after_write(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// Listener que só aceita uma conexão quando há vaga.
struct LimitedListener {
    inner: TcpListener,
    slots: Arc<Semaphore>,
    limits: HttpLimits,
}

impl Listener for LimitedListener {
    type Io = LimitedIo;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let Ok(permit) = Arc::clone(&self.slots).acquire_owned().await else {
            // O semáforo nunca é fechado; se fosse, não haveria vaga a conceder.
            return std::future::pending().await;
        };
        let (stream, peer) = Listener::accept(&mut self.inner).await;
        let connection = Connection::accepted(peer, self.limits);
        let io = LimitedIo {
            stream,
            connection,
            sleep: Box::pin(tokio::time::sleep(self.limits.header_read_timeout)),
            _permit: permit,
        };
        (io, peer)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

impl Connected<IncomingStream<'_, LimitedListener>> for Connection {
    fn connect_info(stream: IncomingStream<'_, LimitedListener>) -> Self {
        stream.io().connection.clone()
    }
}

/// Marca início e fim da requisição na conexão e repassa às rotas o endereço
/// remoto (`ConnectInfo<SocketAddr>`) e o prazo do corpo.
async fn track_request(mut request: Request, next: Next) -> Response {
    let connection = request
        .extensions_mut()
        .remove::<ConnectInfo<Connection>>()
        .map(|info| info.0);
    let Some(connection) = connection else {
        return next.run(request).await;
    };
    connection.request_started();
    let extensions = request.extensions_mut();
    extensions.insert(ConnectInfo(connection.peer));
    extensions.insert(BodyReadTimeout(connection.limits.body_read_timeout));
    let mut response = next.run(request).await;
    if response.status() == StatusCode::REQUEST_TIMEOUT {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    connection.response_ready();
    response
}

/// Serve `router` em `listener` com `limits` até `shutdown` terminar.
pub async fn serve_with_limits<F>(
    listener: TcpListener,
    router: Router,
    limits: HttpLimits,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let slots = limits.max_connections.clamp(1, Semaphore::MAX_PERMITS);
    let listener = LimitedListener {
        inner: listener,
        slots: Arc::new(Semaphore::new(slots)),
        limits,
    };
    let router = router.layer(middleware::from_fn(track_request));
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<Connection>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
