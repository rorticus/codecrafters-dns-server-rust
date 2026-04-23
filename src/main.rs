use std::net::SocketAddr;
#[allow(unused_imports)]
use std::net::UdpSocket;

use crate::dns::{DnsAnswer, DnsMessage, DnsQuestion};
use clap::Parser;
use rand::random;

mod dns;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    resolver: Option<String>,
}

fn main() {
    let args: Args = Args::parse();

    let resolver = args.resolver;

    if let Some(ref r) = resolver {
        println!("Using resolver: {}", r);
    }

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

                let mut answers: Vec<DnsAnswer> = incoming_message
                    .questions
                    .iter()
                    .map(|question| DnsAnswer {
                        labels: question.labels.clone(),
                        answer_type: 1,
                        answer_class: 1,
                        ttl: 60,
                        length: 4,
                        data: vec![0x08, 0x08, 0x08, 0x08],
                    })
                    .collect();

                if let Some(ref r) = resolver {
                    // forward each question
                    for i in 0..incoming_message.questions.len() {
                        let new_message =
                            resolve(r.clone(), &incoming_message.questions[i]).unwrap();

                        if new_message.answers.len() > 0 {
                            answers[i] = new_message.answers[0].clone();
                        }
                    }
                }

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
                    questions: incoming_message
                        .questions
                        .iter()
                        .map(|question| DnsQuestion {
                            labels: question.labels.clone(),
                            question_class: 1,
                            question_type: 1,
                        })
                        .collect(),
                    answers: answers,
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

    fn resolve(
        host: String,
        question: &DnsQuestion,
    ) -> Result<DnsMessage, Box<dyn std::error::Error>> {
        let addr: SocketAddr = host.parse()?;

        let message = DnsMessage {
            id: random(),
            op_code: 0,
            truncation: false,
            recursion_desired: false,
            recursion_available: false,
            additional_record_count: 0,
            authoritative_answer: false,
            header_type: dns::HeaderType::Question,
            authority_record_count: 0,
            answers: vec![],
            questions: vec![question.clone()],
            response_code: 0,
        };

        let buf = message.to_bytes()?;

        // send the packet to the server
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.send_to(&buf, addr)?;

        let mut buf = [0; 512];
        let (size, _) = socket.recv_from(&mut buf)?;
        let response = &buf[..size];

        let response_message = DnsMessage::from_bytes(response)?;

        return Ok(response_message);
    }
}
