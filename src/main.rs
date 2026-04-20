#[allow(unused_imports)]
use std::net::UdpSocket;

#[derive(Debug, Clone, Copy)]
enum HeaderType {
    Query = 0,
    Response = 1,
}

#[derive(Debug)]
enum ParseError {
    InvalidLength(usize),
}

#[derive(Debug)]
struct DnsHeader {
    id: u16,
    header_type: HeaderType,
    op_code: u8,
    authoritative_answer: bool,
    truncation: bool,
    recursion_desired: bool,
    recursion_available: bool,
    response_code: u8,
    question_count: u16,
    answer_record_count: u16,
    authority_record_count: u16,
    additional_record_count: u16,
}
#[derive(Debug)]
struct DnsQuestion {
    labels: Vec<String>,
    question_type: u16,
    question_class: u16,
}

#[derive(Debug)]
struct DnsAnswer {
    labels: Vec<String>,
    answer_type: u16,
    answer_class: u16,
    ttl: u32,
    length: u16,
    data: Vec<u8>,
}

impl DnsAnswer {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        // convert the labels
        let mut bytes = Vec::<u8>::new();

        for label in &self.labels {
            let len = u8::try_from(label.len())?;
            bytes.push(len);
            bytes.extend(label.as_bytes())
        }
        bytes.push(0);

        bytes.extend(self.answer_type.to_be_bytes());
        bytes.extend(self.answer_class.to_be_bytes());
        bytes.extend(self.ttl.to_be_bytes());
        bytes.extend(self.length.to_be_bytes());
        bytes.extend(self.data.clone());

        return Ok(bytes);
    }
}

impl DnsQuestion {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        // convert the labels
        let mut bytes = Vec::<u8>::new();

        for label in &self.labels {
            let len = u8::try_from(label.len())?;
            bytes.push(len);
            bytes.extend(label.as_bytes())
        }
        bytes.push(0);

        let [type_hi, type_lo] = self.question_type.to_be_bytes();
        let [class_hi, class_lo] = self.question_class.to_be_bytes();

        bytes.push(type_hi);
        bytes.push(type_lo);
        bytes.push(class_hi);
        bytes.push(class_lo);

        return Ok(bytes);
    }
}

impl DnsHeader {
    fn from_bytes(b: &[u8]) -> Result<Self, ParseError> {
        if b.len() != 12 {
            return Err(ParseError::InvalidLength(b.len()));
        }

        Ok(Self {
            id: u16::from_be_bytes([b[0], b[1]]), // bytes 0, 1
            header_type: if b[2] >> 7 == 1 {
                HeaderType::Response
            } else {
                HeaderType::Query
            }, // byte 2 bit 7
            op_code: (b[2] >> 3) & 0x7F,          // byte 2 bits 6 - 2
            authoritative_answer: b[2] & 0b100 > 0, // byte 2 bit 2
            truncation: b[2] & 0b010 > 0,         // byte 2 bit 1
            recursion_desired: b[2] & 0b001 > 0,  // byte 2 bit 0
            recursion_available: b[3] >> 7 > 0,   // byte 3 bit 7,
            // reserved byte 3 bit 6 - 4,
            response_code: b[3] & 0b1111, // byte 3 bits 3 - 0,
            question_count: u16::from_be_bytes([b[4], b[5]]), // bytes 4, 5
            answer_record_count: u16::from_be_bytes([b[6], b[7]]), // byts 6, 7
            authority_record_count: u16::from_be_bytes([b[8], b[9]]), // bytes 8, 9
            additional_record_count: u16::from_be_bytes([b[10], b[11]]), // bytes 10, 11
        })
    }

    fn to_bytes(&self) -> [u8; 12] {
        // bytes 1 and 2
        let [id_hi, id_low] = self.id.to_be_bytes();

        // byte 3
        let header_type = match self.header_type {
            HeaderType::Query => 0u8,
            HeaderType::Response => 1u8,
        };
        let operation_code = self.op_code & 0x0F;
        let authoritative_answer = self.authoritative_answer as u8;
        let truncation = self.truncation as u8;
        let recursion_desired = self.recursion_desired as u8;

        // byte 4
        let recursion_available = self.recursion_available as u8;
        let response_code = self.response_code & 0x0F;

        // byte 5 and 6
        let [qdcount_hi, qdcount_lo] = self.question_count.to_be_bytes();
        let [ancount_hi, ancount_lo] = self.answer_record_count.to_be_bytes();
        let [nscount_hi, nscount_lo] = self.authority_record_count.to_be_bytes();
        let [nrcount_hi, nrcount_lo] = self.additional_record_count.to_be_bytes();

        return [
            id_hi,  // byte 0 id
            id_low, // byte 1 id
            (header_type << 7)
                | (operation_code << 3)
                | (authoritative_answer << 2)
                | (truncation << 1)
                | recursion_desired, // byte 2
            (recursion_available << 7) | response_code, // byte 3
            qdcount_hi, // byte 4
            qdcount_lo, // byte 5,
            ancount_hi, // byte 6
            ancount_lo, // byte 7
            nscount_hi, // byte 8
            nscount_lo, // byte 9
            nrcount_hi, // byte 10
            nrcount_lo, // byte 11
        ];
    }
}

fn main() {
    // You can use print statements as follows for debugging, they'll be visible when running tests.
    println!("Logs from your program will appear here!");

    let udp_socket = UdpSocket::bind("127.0.0.1:2053").expect("Failed to bind to address");
    let mut buf = [0; 512];

    loop {
        match udp_socket.recv_from(&mut buf) {
            Ok((size, source)) => {
                println!("Received {} bytes from {}", size, source);

                let mut response = Vec::new();

                let question = DnsQuestion {
                    labels: vec!["codecrafters".to_string(), "io".to_string()],
                    question_type: 1,
                    question_class: 1,
                };

                let answer = DnsAnswer {
                    labels: vec!["codecrafters".to_string(), "io".to_string()],
                    answer_type: 1,
                    answer_class: 1,
                    ttl: 60,
                    length: 4,
                    data: vec![0x08, 0x08, 0x08, 0x08],
                };

                let header = DnsHeader {
                    id: 1234,
                    header_type: HeaderType::Response,
                    op_code: 0,
                    authoritative_answer: false,
                    truncation: false,
                    recursion_desired: false,
                    recursion_available: false,
                    response_code: 0,
                    question_count: 1,
                    answer_record_count: 1,
                    authority_record_count: 0,
                    additional_record_count: 0,
                };

                response.extend(header.to_bytes());
                response.extend(question.to_bytes().unwrap());
                response.extend(answer.to_bytes().unwrap());

                udp_socket
                    .send_to(&response, source)
                    .expect("Failed to send response");
            }
            Err(e) => {
                eprintln!("Error receiving data: {}", e);
                break;
            }
        }
    }
}
