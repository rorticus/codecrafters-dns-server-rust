#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HeaderType {
    Question = 0,
    Response = 1,
}

#[derive(Debug)]
pub enum ParseError {
    InvalidLength(usize),
}

impl std::error::Error for ParseError {}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            ParseError::InvalidLength(len) => write!(f, "Invalid length: {}", len),
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct DnsQuestion {
    pub labels: Vec<String>,
    pub question_type: u16,
    pub question_class: u16,
}

#[derive(Debug, PartialEq, Clone)]
pub struct DnsAnswer {
    pub labels: Vec<String>,
    pub answer_type: u16,
    pub answer_class: u16,
    pub ttl: u32,
    pub length: u16,
    pub data: Vec<u8>,
}

pub struct DnsMessage {
    pub id: u16,
    pub header_type: HeaderType,
    pub op_code: u8,
    pub authoritative_answer: bool,
    pub truncation: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub response_code: u8,
    pub authority_record_count: u16,
    pub additional_record_count: u16,

    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
}

impl DnsMessage {
    fn header_as_bytes(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let header_type = match self.header_type {
            HeaderType::Question => 0u8,
            HeaderType::Response => 1u8,
        };
        let operation_code = self.op_code & 0x0F;
        let authoritative_answer = self.authoritative_answer as u8;
        let truncation = self.truncation as u8;
        let recursion_desired = self.recursion_desired as u8;

        let recursion_available = self.recursion_available as u8;
        let response_code = self.response_code & 0x0F;

        let mut bytes = Vec::new();

        // bytes 0, 1
        bytes.extend(self.id.to_be_bytes());

        // byte 2
        bytes.push(
            (header_type << 7)
                | (operation_code << 3)
                | (authoritative_answer << 2)
                | (truncation << 1)
                | recursion_desired,
        );

        // byte 3
        bytes.push((recursion_available << 7) | response_code);

        // bytes 4, 5
        bytes.extend(u16::try_from(self.questions.len())?.to_be_bytes());

        // bytes 6, 7
        bytes.extend(u16::try_from(self.answers.len())?.to_be_bytes());

        // bytes 8, 9
        bytes.extend(self.authority_record_count.to_be_bytes());

        // bytes 10, 11
        bytes.extend(self.additional_record_count.to_be_bytes());

        return Ok(bytes);
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut bytes = Vec::new();

        bytes.extend(self.header_as_bytes()?);

        for question in &self.questions {
            bytes.extend(question.to_bytes()?);
        }

        for answer in &self.answers {
            bytes.extend(answer.to_bytes()?);
        }

        return Ok(bytes);
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
        if b.len() < 12 {
            return Err(ParseError::InvalidLength(b.len()).into());
        }

        let question_count = u16::from_be_bytes([b[4], b[5]]);
        let answer_record_count = u16::from_be_bytes([b[6], b[7]]);

        let mut questions = Vec::new();
        let mut answers = Vec::new();

        let mut pos = 12;
        for _i in 0..question_count {
            questions.push(DnsQuestion::from_bytes(b, &mut pos)?);
        }

        for _i in 0..answer_record_count {
            answers.push(DnsAnswer::from_bytes(b, &mut pos)?);
        }

        return Ok(Self {
            id: u16::from_be_bytes([b[0], b[1]]), // bytes 0, 1
            header_type: if b[2] >> 7 == 1 {
                HeaderType::Response
            } else {
                HeaderType::Question
            }, // byte 2 bit 7
            op_code: (b[2] >> 3) & 0x7F,          // byte 2 bits 6 - 2
            authoritative_answer: b[2] & 0b100 > 0, // byte 2 bit 2
            truncation: b[2] & 0b010 > 0,         // byte 2 bit 1
            recursion_desired: b[2] & 0b001 > 0,  // byte 2 bit 0
            recursion_available: b[3] >> 7 > 0,   // byte 3 bit 7,
            // reserved byte 3 bit 6 - 4,
            response_code: b[3] & 0b1111, // byte 3 bits 3 - 0,
            authority_record_count: u16::from_be_bytes([b[8], b[9]]), // bytes 8, 9
            additional_record_count: u16::from_be_bytes([b[10], b[11]]), // bytes 10, 11
            questions: questions,
            answers: answers,
        });
    }
}

impl DnsAnswer {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        // convert the labels
        let mut bytes = Vec::<u8>::new();

        bytes.extend(labels_to_bytes(&self.labels)?);

        bytes.extend(self.answer_type.to_be_bytes());
        bytes.extend(self.answer_class.to_be_bytes());
        bytes.extend(self.ttl.to_be_bytes());
        bytes.extend(self.length.to_be_bytes());
        bytes.extend(self.data.clone());

        return Ok(bytes);
    }

    fn from_bytes(bytes: &[u8], pos: &mut usize) -> Result<Self, Box<dyn std::error::Error>> {
        let labels = labels_from_bytes(bytes, pos)?;

        let answer_type = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
        *pos += 2;

        let answer_class = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
        *pos += 2;

        let ttl = u32::from_be_bytes([
            bytes[*pos],
            bytes[*pos + 1],
            bytes[*pos + 2],
            bytes[*pos + 3],
        ]);
        *pos += 4;

        let data_len = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
        *pos += 2;

        let mut data = Vec::new();
        for _i in 0..data_len {
            data.push(bytes[*pos]);
            *pos += 1;
        }

        return Ok(DnsAnswer {
            labels,
            answer_type,
            answer_class,
            ttl,
            length: data_len,
            data,
        });
    }
}

impl DnsQuestion {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        // convert the labels
        let mut bytes = Vec::<u8>::new();

        bytes.extend(labels_to_bytes(&self.labels)?);

        let [type_hi, type_lo] = self.question_type.to_be_bytes();
        let [class_hi, class_lo] = self.question_class.to_be_bytes();

        bytes.push(type_hi);
        bytes.push(type_lo);
        bytes.push(class_hi);
        bytes.push(class_lo);

        return Ok(bytes);
    }

    fn from_bytes(bytes: &[u8], pos: &mut usize) -> Result<Self, Box<dyn std::error::Error>> {
        let labels = labels_from_bytes(bytes, pos)?;

        let question_type = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
        *pos += 2;

        let question_class = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
        *pos += 2;

        return Ok(DnsQuestion {
            labels,
            question_type,
            question_class,
        });
    }
}

fn labels_from_bytes(
    bytes: &[u8],
    pos: &mut usize,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut labels = Vec::new();

    // parse the labels
    while bytes[*pos] != 0 {
        let first_byte = bytes[*pos];

        if first_byte & 0b11000000 > 0 {
            // it's a pointer
            let mut pointer_pos = (first_byte & 0b00111111) as usize;
            labels.extend(labels_from_bytes(bytes, &mut pointer_pos)?);
            break;
        } else {
            // it's a sequence of labels
            let mut label = String::new();

            // consume the length
            *pos += 1;

            for _i in 0..first_byte {
                label.push(bytes[*pos] as char);
                *pos += 1;
            }

            labels.push(label);
        }
    }

    // consume the 0 byte or pointer
    *pos += 1;

    return Ok(labels);
}

fn labels_to_bytes(labels: &Vec<String>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::<u8>::new();

    for label in labels {
        let len = u8::try_from(label.len())?;
        bytes.push(len);
        bytes.extend(label.as_bytes())
    }
    bytes.push(0);

    return Ok(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_round_trip_answer() {
        let answer = DnsAnswer {
            labels: vec!["hello".to_string(), "world".to_string()],
            answer_class: 1,
            answer_type: 2,
            ttl: 1234,
            length: 4,
            data: vec![1, 2, 3, 4],
        };

        let bytes = answer.to_bytes().unwrap();
        let mut pos = 0;
        let result = DnsAnswer::from_bytes(&bytes, &mut pos).unwrap();

        assert_eq!(result.labels, answer.labels);
        assert_eq!(result.answer_class, answer.answer_class);
        assert_eq!(result.answer_type, answer.answer_type);
        assert_eq!(result.ttl, answer.ttl);
        assert_eq!(result.length, answer.length);
        assert_eq!(result.data, answer.data);
    }

    #[test]
    fn test_round_trip_question() {
        let question = DnsQuestion {
            labels: vec!["hello".to_string(), "world".to_string()],
            question_class: 1,
            question_type: 2,
        };

        let bytes = question.to_bytes().unwrap();
        let mut pos = 0;
        let result = DnsQuestion::from_bytes(&bytes, &mut pos).unwrap();

        assert_eq!(result.labels, question.labels);
        assert_eq!(result.question_class, question.question_class);
        assert_eq!(result.question_type, question.question_type);
    }

    #[test]
    fn test_round_trip_message() {
        let message = DnsMessage {
            id: 1234,
            header_type: HeaderType::Question,
            op_code: 1,
            authoritative_answer: true,
            truncation: false,
            recursion_desired: true,
            recursion_available: false,
            response_code: 4,
            authority_record_count: 0,
            additional_record_count: 0,
            questions: vec![DnsQuestion {
                labels: vec!["hello".to_string(), "world".to_string()],
                question_class: 1,
                question_type: 2,
            }],
            answers: vec![DnsAnswer {
                labels: vec!["hello".to_string(), "world".to_string()],
                answer_class: 1,
                answer_type: 2,
                ttl: 1234,
                length: 4,
                data: vec![1, 2, 3, 4],
            }],
        };

        let bytes = message.to_bytes().unwrap();
        let result = DnsMessage::from_bytes(&bytes).unwrap();

        assert_eq!(result.id, message.id);
        assert_eq!(result.op_code, message.op_code);
        assert_eq!(result.header_type, message.header_type);
        assert_eq!(result.authoritative_answer, message.authoritative_answer);
        assert_eq!(result.truncation, message.truncation);
        assert_eq!(result.recursion_desired, message.recursion_desired);
        assert_eq!(result.recursion_available, message.recursion_available);

        assert_eq!(result.questions.len(), message.questions.len());
        for i in 0..result.questions.len() {
            assert_eq!(result.questions[i], message.questions[i]);
        }

        assert_eq!(result.answers.len(), message.answers.len());
        for i in 0..result.answers.len() {
            assert_eq!(result.answers[i], message.answers[i]);
        }
    }

    #[test]
    fn test_headers_seq() {
        let bytes = [1, b'F', 3, b'I', b'S', b'I', 4, b'A', b'R', b'P', b'A', 0];

        let mut pos: usize = 0;
        let labels = labels_from_bytes(&bytes, &mut pos).unwrap();

        assert_eq!(labels, vec!["F", "ISI", "ARPA"]);
    }

    #[test]
    fn test_headers_seq_pointer() {
        let bytes = [
            1, b'F', 3, b'I', b'S', b'I', 4, b'A', b'R', b'P', b'A', 0, 3, b'F', b'O', b'O',
            0b11000000,
        ];

        let mut pos: usize = 12;
        let labels = labels_from_bytes(&bytes, &mut pos).unwrap();

        assert_eq!(labels, vec!["FOO", "F", "ISI", "ARPA"]);
    }

    #[test]
    fn test_headers_pointer() {
        let bytes = [
            1, b'F', 3, b'I', b'S', b'I', 4, b'A', b'R', b'P', b'A', 0, 0b11000000,
        ];

        let mut pos: usize = 12;
        let labels = labels_from_bytes(&bytes, &mut pos).unwrap();

        assert_eq!(labels, vec!["F", "ISI", "ARPA"]);
    }
}
