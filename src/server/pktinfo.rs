//! Answering from the address a datagram was sent to, on a socket bound to `::`.
//!
//! Without this, an answer leaves from whichever address the routing table picks. On a computer
//! with several addresses that can differ from the one the phone sent to, and the phone ignores
//! it. IPV6_PKTINFO tells us the address on receiving, and sets it on sending. On a dual-stack
//! socket it works for IPv4 too, as ::ffff:a.b.c.d (Linux and macOS).

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;

/// Our address, and the interface it came in on.
pub type Local = (Ipv6Addr, u32);

/// Asks for the address of each datagram, on a socket bound to `::`. Returns whether it will
/// get them.
pub fn enable(s: &UdpSocket) -> bool {
    if !s.local_addr().is_ok_and(|a| a.is_ipv6() && a.ip().is_unspecified()) {
        return false;
    }
    let on: libc::c_int = 1;
    let r = unsafe {
        libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &on as *const _ as *const libc::c_void, size_of::<libc::c_int>() as libc::socklen_t)
    };
    r == 0
}

/// Room for one IPV6_PKTINFO, aligned for cmsghdr.
#[repr(C, align(8))]
struct Control([u8; 64]);

/// Like recv_from, with the address the datagram was sent to, when the system says.
pub fn recv(s: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<Local>)> {
    unsafe {
        let mut from: libc::sockaddr_in6 = zeroed();
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
        let mut control = Control([0; 64]);
        let mut msg: libc::msghdr = zeroed();
        msg.msg_name = &mut from as *mut _ as *mut libc::c_void;
        msg.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = size_of::<Control>() as _;
        let n = libc::recvmsg(s.as_raw_fd(), &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if from.sin6_family as i32 != libc::AF_INET6 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not from IPv6"));
        }
        let mut local = None;
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::IPPROTO_IPV6 && (*c).cmsg_type == libc::IPV6_PKTINFO {
                let info: libc::in6_pktinfo = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::in6_pktinfo);
                local = Some((Ipv6Addr::from(info.ipi6_addr.s6_addr), info.ipi6_ifindex as u32));
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        let peer = SocketAddrV6::new(Ipv6Addr::from(from.sin6_addr.s6_addr), u16::from_be(from.sin6_port), from.sin6_flowinfo, from.sin6_scope_id);
        Ok((n as usize, peer.into(), local))
    }
}

/// Like send_to, from this address of ours.
pub fn send(s: &UdpSocket, data: &[u8], to: SocketAddr, (addr, ifindex): Local) -> io::Result<usize> {
    let to = match to {
        SocketAddr::V6(a) => a,
        SocketAddr::V4(a) => SocketAddrV6::new(a.ip().to_ipv6_mapped(), a.port(), 0, 0),
    };
    unsafe {
        let mut dst: libc::sockaddr_in6 = zeroed();
        dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        dst.sin6_port = to.port().to_be();
        dst.sin6_addr.s6_addr = to.ip().octets();
        dst.sin6_scope_id = to.scope_id();
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        {
            dst.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
        }
        let mut info: libc::in6_pktinfo = zeroed();
        info.ipi6_addr.s6_addr = addr.octets();
        // the interface only matters for a link-local address; otherwise routing picks it
        info.ipi6_ifindex = if addr.is_unicast_link_local() { ifindex as _ } else { 0 };
        let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
        let mut control = Control([0; 64]);
        let space = libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as u32) as usize;
        let mut msg: libc::msghdr = zeroed();
        msg.msg_name = &mut dst as *mut _ as *mut libc::c_void;
        msg.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::IPPROTO_IPV6;
        (*c).cmsg_type = libc::IPV6_PKTINFO;
        (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::in6_pktinfo, info);
        let n = libc::sendmsg(s.as_raw_fd(), &msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The address each datagram was sent to comes back, and answers can leave from it.
    #[test]
    fn answers_from_the_address_asked() {
        let s = super::super::dual_stack(0).unwrap();
        assert!(enable(&s));
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let port = s.local_addr().unwrap().port();
        let mut buf = [0; 16];
        // over IPv6, and IPv4 (Linux and macOS both tell)
        for (ours, theirs) in [("::1", "[::1]:0"), ("127.0.0.1", "127.0.0.1:0")] {
            let c = UdpSocket::bind(theirs).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c.send_to(b"hi", (ours, port)).unwrap();
            let (n, peer, local) = recv(&s, &mut buf).unwrap();
            assert_eq!((&buf[..n], peer.ip().to_canonical()), (&b"hi"[..], c.local_addr().unwrap().ip()));
            let want: std::net::IpAddr = ours.parse().unwrap();
            let l = local.unwrap();
            assert_eq!(std::net::IpAddr::V6(l.0).to_canonical(), want);
            send(&s, b"ok", peer, l).unwrap();
            let (n, from) = c.recv_from(&mut buf).unwrap();
            assert_eq!((&buf[..n], from.ip().to_canonical(), from.port()), (&b"ok"[..], want, port));
        }
    }
}
