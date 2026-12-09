//! SIP messages (RFC 3261): parsing, building and the odd helper.

#[derive(Clone, Debug)]
pub enum Start {
    Request { method: String, uri: String },
    Response { code: u16, reason: String },
}

#[derive(Clone, Debug)]
pub struct Msg {
    pub start: Start,
    /// Name and value, in order. Names are in full, never compact.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn full_name(n: &str) -> &str {
    match &n.to_ascii_lowercase()[..] {
        "v" => "Via",
        "f" => "From",
        "t" => "To",
        "i" => "Call-ID",
        "m" => "Contact",
        "c" => "Content-Type",
        "l" => "Content-Length",
        "e" => "Content-Encoding",
        "s" => "Subject",
        "k" => "Supported",
        "o" => "Event",
        "u" => "Allow-Events",
        "r" => "Refer-To",
        "b" => "Referred-By",
        "x" => "Session-Expires",
        "a" => "Accept-Contact",
        "d" => "Request-Disposition",
        "j" => "Reject-Contact",
        _ => n,
    }
}

impl Msg {
    pub fn parse(data: &[u8]) -> Option<Msg> {
        let start = data.iter().position(|b| !b"\r\n".contains(b))?;
        let data = &data[start..];
        let head = data.windows(4).position(|w| w == b"\r\n\r\n")?;
        let text = std::str::from_utf8(&data[..head]).ok()?;
        let mut lines = text.split("\r\n");
        let first = lines.next()?;
        let start = if let Some(r) = first.strip_prefix("SIP/2.0 ") {
            let (code, reason) = r.split_once(' ').unwrap_or((r, ""));
            let code = code.parse().ok().filter(|c| (100..700).contains(c))?;
            Start::Response { code, reason: reason.into() }
        } else {
            let mut w = first.split(' ');
            let (method, uri, version) = (w.next()?, w.next()?, w.next()?);
            if version != "SIP/2.0" || w.next().is_some() || method.is_empty() || uri.is_empty() {
                return None;
            }
            Start::Request { method: method.into(), uri: uri.into() }
        };
        let mut headers: Vec<(String, String)> = vec![];
        for l in lines {
            if l.starts_with([' ', '\t']) {
                let last = headers.last_mut()?;
                if !last.1.is_empty() {
                    last.1.push(' ');
                }
                last.1.push_str(l.trim());
                continue;
            }
            let (n, v) = l.split_once(':')?;
            if headers.len() >= 200 {
                return None;
            }
            headers.push((full_name(n.trim()).into(), v.trim().into()));
        }
        let mut m = Msg { start, headers, body: vec![] };
        let body = &data[head + 4..];
        let n = match m.get("Content-Length") {
            Some(n) => n.parse().ok()?,
            None => body.len(),
        };
        m.body = body.get(..n)?.to_vec();
        for h in ["Via", "From", "To", "Call-ID", "CSeq"] {
            m.get(h)?;
        }
        m.cseq()?;
        Some(m)
    }

    pub fn request(method: &str, uri: &str) -> Msg {
        Msg { start: Start::Request { method: method.into(), uri: uri.into() }, headers: vec![], body: vec![] }
    }

    /// A response with the headers every response copies.
    pub fn response(req: &Msg, code: u16, reason: &str) -> Msg {
        let mut m = Msg { start: Start::Response { code, reason: reason.into() }, headers: vec![], body: vec![] };
        for (n, v) in &req.headers {
            if ["via", "from", "to", "call-id", "cseq"].contains(&&n.to_ascii_lowercase()[..]) {
                m.add(n, v.clone());
            }
        }
        m
    }

    pub fn build(&self) -> Vec<u8> {
        let mut s = match &self.start {
            Start::Request { method, uri } => format!("{method} {uri} SIP/2.0\r\n"),
            Start::Response { code, reason } => format!("SIP/2.0 {code} {reason}\r\n"),
        };
        for (n, v) in &self.headers {
            if !n.eq_ignore_ascii_case("Content-Length") {
                s += &format!("{n}: {v}\r\n");
            }
        }
        s += &format!("Content-Length: {}\r\n\r\n", self.body.len());
        [s.as_bytes(), &self.body].concat()
    }

    pub fn method(&self) -> &str {
        match &self.start {
            Start::Request { method, .. } => method,
            // of a response: the method it answers
            Start::Response { .. } => self.cseq().map_or("", |c| c.1),
        }
    }

    pub fn uri(&self) -> &str {
        match &self.start {
            Start::Request { uri, .. } => uri,
            _ => "",
        }
    }

    pub fn code(&self) -> u16 {
        match self.start {
            Start::Response { code, .. } => code,
            _ => 0,
        }
    }

    pub fn cseq(&self) -> Option<(u32, &str)> {
        let (n, m) = self.get("CSeq")?.split_once(' ')?;
        Some((n.trim().parse().ok()?, m.trim()))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| &h.1[..])
    }

    /// All values of a header, whether in one line or several.
    pub fn values(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(name)).flat_map(|h| split(&h.1, ',')).collect()
    }

    pub fn add(&mut self, name: &str, value: impl Into<String>) -> &mut Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn push_front(&mut self, name: &str, value: impl Into<String>) {
        let i = self.headers.iter().position(|h| h.0.eq_ignore_ascii_case(name)).unwrap_or(0);
        self.headers.insert(i, (name.into(), value.into()));
    }

    pub fn remove(&mut self, name: &str) {
        self.headers.retain(|h| !h.0.eq_ignore_ascii_case(name));
    }

    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        match self.headers.iter().position(|h| h.0.eq_ignore_ascii_case(name)) {
            Some(i) => self.headers[i].1 = value.into(),
            None => drop(self.add(name, value)),
        }
    }

    /// Replaces a list header with one value per line.
    pub fn set_values(&mut self, name: &str, values: &[String]) {
        let i = self.headers.iter().position(|h| h.0.eq_ignore_ascii_case(name)).unwrap_or(self.headers.len());
        self.remove(name);
        let i = i.min(self.headers.len());
        self.headers.splice(i..i, values.iter().map(|v| (name.to_string(), v.clone())));
    }

    /// The tag of From or To.
    pub fn tag(&self, name: &str) -> Option<&str> {
        param(after_uri(self.get(name)?), "tag")
    }
}

/// Splits at a separator that isn't in quotes or <>.
pub fn split(s: &str, sep: char) -> Vec<&str> {
    let (mut out, mut start, mut quoted, mut angle, mut escaped) = (vec![], 0, false, 0i32, false);
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '<' if !quoted => angle += 1,
            '>' if !quoted => angle -= 1,
            c if c == sep && !quoted && angle <= 0 => {
                out.push(s[start..i].trim());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(s[start..].trim());
    out.retain(|x| !x.is_empty());
    out
}

/// The URI in a value like "Name" <sip:a@b>;tag=x.
pub fn uri_of(v: &str) -> &str {
    // skip a quoted name, which may contain <
    let mut rest = v;
    if let Some(q) = v.trim_start().strip_prefix('"') {
        let mut escaped = false;
        for (i, c) in q.char_indices() {
            if c == '"' && !escaped {
                rest = &q[i + 1..];
                break;
            }
            escaped = c == '\\' && !escaped;
        }
    }
    match rest.find('<') {
        Some(i) => rest[i + 1..].split('>').next().unwrap_or(""),
        None => rest.split(';').next().unwrap_or("").trim(),
    }
}

/// What follows the URI: its parameters.
pub fn after_uri(v: &str) -> &str {
    let u = uri_of(v);
    let end = u.as_ptr() as usize - v.as_ptr() as usize + u.len();
    v.get(end..).unwrap_or("").trim_start_matches('>')
}

/// A parameter from ";a=b;c", without quotes. A parameter without a value gives "".
pub fn param<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    split(s, ';').into_iter().find_map(|p| {
        let (n, v) = p.split_once('=').unwrap_or((p, ""));
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim().trim_matches('"'))
    })
}

/// Parameters of a Digest header.
pub fn digest<'a>(v: &'a str, name: &str) -> Option<&'a str> {
    let rest = v.trim().get(..7).filter(|s| s.eq_ignore_ascii_case("digest ")).map(|_| &v.trim()[7..])?;
    split(rest, ',').into_iter().find_map(|p| {
        let (n, v) = p.split_once('=')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim().trim_matches('"'))
    })
}

/// The user part of a sip: URI, or the number of a tel: URI.
pub fn user(uri: &str) -> &str {
    let lower = uri.get(..4).unwrap_or("").to_ascii_lowercase();
    if lower == "tel:" {
        return uri[4..].split(';').next().unwrap_or("");
    }
    let rest = match uri.split_once(':') {
        Some((s, r)) if s.eq_ignore_ascii_case("sip") || s.eq_ignore_ascii_case("sips") => r,
        _ => return "",
    };
    rest.split_once('@').map_or("", |(u, _)| u.split([';', ':']).next().unwrap_or(""))
}

/// Host and port of a sip: URI whose host is an IPv6 address.
pub fn host_port(uri: &str) -> Option<(std::net::Ipv6Addr, u16)> {
    let rest = uri.split_once(':')?.1;
    let rest = rest.rsplit_once('@').map_or(rest, |x| x.1);
    let (host, rest) = rest.strip_prefix('[')?.split_once(']')?;
    let port = rest.strip_prefix(':').and_then(|p| p.split([';', '?', '>', ',', ' ']).next()?.parse().ok()).unwrap_or(5060);
    Some((host.parse().ok()?, port))
}

/// A phone number as dialled, reduced to its digits: "+1 (00) 2" and "1002;phone-context=x"
/// both work. None if it isn't a number.
pub fn number(uri: &str) -> Option<String> {
    let n: String = user(uri).chars().filter(|c| !matches!(c, '+' | '-' | '.' | '(' | ')' | ' ')).collect();
    (!n.is_empty() && n.len() <= 20 && n.bytes().all(|b| b.is_ascii_digit())).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        for u in ["tel:1002", "tel:1002;phone-context=ims.mnc001.mcc001.3gppnetwork.org", "TEL:+1002", "tel:1-00-2",
                  "sip:1002@x;user=phone", "sip:+1002@x", "sip:1002;phone-context=y@x;user=phone"] {
            assert_eq!(number(u).as_deref(), Some("1002"), "{u}");
        }
        for u in ["", "tel:", "sip:bob@x", "sip:x", "urn:service:sos", "é", "tel:é"] {
            assert_eq!(number(u), None, "{u}");
        }
    }

    #[test]
    fn values() {
        let v = r#""Smith, <Bob>" <sip:b@x;a=1>;tag=T;q="a;b""#;
        assert_eq!(uri_of(v), "sip:b@x;a=1");
        assert_eq!(param(after_uri(v), "tag"), Some("T"));
        assert_eq!(param(after_uri(v), "q"), Some("a;b"));
        assert_eq!(split(r#"<a,b>, "c,d";e, f"#, ','), ["<a,b>", r#""c,d";e"#, "f"]);
        assert_eq!(host_port("sip:u@[fd00::5]:5062;x=1"), Some(("fd00::5".parse().unwrap(), 5062)));
        assert_eq!(digest(r#"Digest username="a,b", nonce="", algorithm=AKAv1-MD5"#, "username"), Some("a,b"));
        assert_eq!(digest(r#"Digest username="a,b", nonce="", algorithm=AKAv1-MD5"#, "nonce"), Some(""));
    }

    #[test]
    fn parse_survives_garbage() {
        let good = b"MESSAGE sip:a@b SIP/2.0\r\nv: SIP/2.0/UDP x;branch=z\r\nf: <sip:a@b>;tag=1\r\nTo: <sip:c@d>\r\ni: 1\r\nCSeq: 1 MESSAGE\r\nX-A: a\r\n b\r\nl:\r\n\t2\r\n\r\nhi";
        let m = Msg::parse(good).unwrap();
        assert_eq!((m.get("via"), m.get("X-A"), &m.body[..]), (Some("SIP/2.0/UDP x;branch=z"), Some("a b"), &b"hi"[..]));
        for _ in 0..50_000 {
            let mut g = good.to_vec();
            let r = crate::base::crypto::random::<8>();
            for k in 0..2 {
                let i = u16::from_be_bytes([r[k * 3], r[k * 3 + 1]]) as usize % g.len();
                g[i] = r[k * 3 + 2];
            }
            g.truncate(g.len() - r[6] as usize % 4);
            if let Some(m) = Msg::parse(&g) {
                for h in &m.headers {
                    (uri_of(&h.1), after_uri(&h.1), param(&h.1, "tag"), digest(&h.1, "x"));
                    (number(&h.1), host_port(&h.1));
                }
                m.build();
            }
        }
    }
}
