#[allow(unused_imports)]
use std::net::UdpSocket;

use crate::dns::DnsAnswer;

mod dns;

fn main() {
    // You can use print statements as follows for debugging, they'll be visible when running tests.
    println!("Logs from your program will appear here!");

    let udp_socket = UdpSocket::bind("127.0.0.1:2053").expect("Failed to bind to address");
    let mut buf = [0; 512];

    loop {
        match udp_socket.recv_from(&mut buf) {
            Ok((size, source)) => {
                println!("Received {} bytes from {}", size, source);

                let incoming_message = match dns::DnsMessage::from_bytes(&buf) {
                    Ok(msg) => msg,
                    Err(e) => {
                        eprintln!("Failed to parse message {}", e);
                        continue;
                    }
                };

                let answer = DnsAnswer {
                    labels: vec!["codecrafters".to_string(), "io".to_string()],
                    answer_class: 0,
                    answer_type: 1,
                    ttl: 1234,
                    length: 4,
                    data: vec![0x08, 0x08, 0x08, 0x08],
                };

                let message = dns::DnsMessage {
                    id: incoming_message.id,
                    header_type: dns::HeaderType::Response,
                    op_code: incoming_message.op_code,
                    authoritative_answer: false,
                    truncation: false,
                    recursion_desired: incoming_message.recursion_desired,
                    recursion_available: false,
                    response_code: if incoming_message.op_code == 0 { 0 } else { 4 },
                    authority_record_count: 0,
                    additional_record_count: 0,
                    questions: incoming_message.questions,
                    answers: vec![answer],
                };

                udp_socket
                    .send_to(&message.to_bytes().unwrap(), source)
                    .expect("Failed to send response");
            }
            Err(e) => {
                eprintln!("Error receiving data: {}", e);
                break;
            }
        }
    }
}
