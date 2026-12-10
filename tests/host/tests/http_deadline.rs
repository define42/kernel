#[path = "../../../abi.rs"]
mod abi;
#[path = "../../../userspace/http.rs"]
mod http;
#[allow(dead_code)]
#[path = "../../../userspace/syscall.rs"]
mod user_abi;

mod syscall {
    pub use crate::user_abi::State;

    // Model an idle socket so only the request deadline can close it.
    pub struct Socket(pub State);

    impl Socket {
        pub fn state(&self) -> State {
            self.0
        }

        pub fn listen(&mut self, _: u16) -> Result<(), i64> {
            self.0 = State::Listen;
            Ok(())
        }

        pub fn abort(&mut self) {
            self.0 = State::Closed;
        }

        pub fn can_recv(&self) -> bool {
            false
        }

        pub fn can_send(&self) -> bool {
            false
        }

        pub fn send_queue(&self) -> usize {
            0
        }

        pub fn recv_slice(&mut self, _: &mut [u8]) -> Result<usize, i64> {
            unreachable!("no incoming request bytes")
        }

        pub fn send_slice(&mut self, _: &[u8]) -> Result<usize, i64> {
            unreachable!("no outgoing response")
        }

        pub fn close(&mut self) {
            unreachable!("no response to close")
        }
    }
}

#[test]
fn fresh_connection_gets_its_full_request_deadline_after_a_canceled_handshake() {
    use syscall::{Socket, State};

    let mut connection = http::Connection::new();
    let mut socket = Socket(State::SynReceived);
    connection.poll(&mut socket, 0);
    socket.0 = State::Listen;
    connection.poll(&mut socket, 100);
    socket.0 = State::SynReceived;
    connection.poll(&mut socket, 10_000);
    assert!(matches!(socket.0, State::SynReceived));

    socket.0 = State::Established;
    connection.poll(&mut socket, 10_100);
    connection.poll(&mut socket, 15_099);
    assert!(matches!(socket.0, State::Established));
    connection.poll(&mut socket, 15_100);
    assert!(matches!(socket.0, State::Closed));
}
