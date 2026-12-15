use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetBestInterfaceEx, GetExtendedTcpTable, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION,
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2, MIB_TCP_STATE_LISTEN, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN6_ADDR, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

use super::{NetworkProber, RemoteEndpoint, TransportProto};

const IP_SUCCESS: u32 = 0;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

#[derive(Debug, Default, Clone, Copy)]
pub struct WinNetworkProber;

struct OwnedIcmpHandle(HANDLE);

impl Drop for OwnedIcmpHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: Handle was opened by `IcmpCreateFile`.
            unsafe {
                let _ = IcmpCloseHandle(self.0);
            }
        }
    }
}

fn send_ipv4_echo(
    dest: Ipv4Addr,
    timeout_ms: u32,
    ttl: Option<u8>,
) -> io::Result<Option<(IpAddr, f32, u32)>> {
    // SAFETY: `IcmpCreateFile` takes no parameters and returns a user-mode ICMP handle.
    let icmp_handle = unsafe { IcmpCreateFile() }
        .map_err(|e| io::Error::other(format!("IcmpCreateFile failed: {e}")))?;
    let guard = OwnedIcmpHandle(icmp_handle);

    let payload = b"DPingProbePacket";
    // Reply buffer must hold ICMP_ECHO_REPLY + payload + 8 bytes + IO_STATUS_BLOCK overhead.
    let mut reply_words = [0u64; 128];
    let reply_bytes_len = size_of::<[u64; 128]>() as u32;

    let options = ttl.map(|t| IP_OPTION_INFORMATION {
        Ttl: t,
        ..Default::default()
    });
    let options_ptr = options.as_ref().map(|o| o as *const IP_OPTION_INFORMATION);

    let dest_addr = u32::from_ne_bytes(dest.octets());
    let started = Instant::now();

    // SAFETY: `guard.0` is valid, payload and reply buffer remain live and aligned for the synchronous call.
    let count = unsafe {
        IcmpSendEcho2(
            guard.0,
            None,
            None,
            None,
            dest_addr,
            payload.as_ptr().cast(),
            payload.len() as u16,
            options_ptr,
            reply_words.as_mut_ptr().cast(),
            reply_bytes_len,
            timeout_ms,
        )
    };

    let elapsed_ms = started.elapsed().as_secs_f32() * 1000.0;
    if count == 0 {
        return Ok(None);
    }

    // SAFETY: `reply_words` is `u64`-aligned and >= size_of::<ICMP_ECHO_REPLY>().
    let reply = unsafe { &*(reply_words.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
    if reply.Status == IP_SUCCESS || reply.Status == IP_TTL_EXPIRED_TRANSIT {
        let hop_ip = IpAddr::V4(Ipv4Addr::from(reply.Address.to_ne_bytes()));
        let rtt = if reply.RoundTripTime == 0 {
            elapsed_ms.min(0.99)
        } else {
            reply.RoundTripTime as f32
        };
        Ok(Some((hop_ip, rtt, reply.Status)))
    } else {
        Ok(None)
    }
}

impl NetworkProber for WinNetworkProber {
    fn discover_tcp_endpoints(&self, pid: u32) -> io::Result<Vec<RemoteEndpoint>> {
        let mut size: u32 = 0;
        // SAFETY: First call queries required buffer size in `size`.
        let err = unsafe {
            GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if err != 0 && err != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        if size < size_of::<u32>() as u32 {
            return Ok(Vec::new());
        }

        let word_count = (size as usize).div_ceil(size_of::<u32>()).max(4);
        let mut buf = vec![0u32; word_count];
        let mut actual_size = (buf.len() * size_of::<u32>()) as u32;

        // SAFETY: `buf` is 4-byte aligned and `actual_size` equals its byte capacity.
        let err2 = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut actual_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if err2 != 0 {
            return Err(io::Error::from_raw_os_error(err2 as i32));
        }

        let buf_bytes = (actual_size as usize).min(buf.len() * size_of::<u32>());
        if buf_bytes < size_of::<u32>() {
            return Ok(Vec::new());
        }

        // SAFETY: `buf` has at least 4 bytes, matching `MIB_TCPTABLE_OWNER_PID::dwNumEntries`.
        let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let num_entries = unsafe { (*table_ptr).dwNumEntries as usize };
        let header_size = size_of::<u32>();
        let max_rows = (buf_bytes.saturating_sub(header_size)) / size_of::<MIB_TCPROW_OWNER_PID>();
        let count = num_entries.min(max_rows);

        let rows_ptr = unsafe {
            (buf.as_ptr().cast::<u8>())
                .add(header_size)
                .cast::<MIB_TCPROW_OWNER_PID>()
        };

        let mut endpoints = Vec::new();
        for idx in 0..count {
            // SAFETY: `idx < count <= max_rows`, within `buf_bytes`.
            let row = unsafe { rows_ptr.add(idx).read_unaligned() };
            if row.dwOwningPid != pid {
                continue;
            }
            if row.dwState == MIB_TCP_STATE_LISTEN.0 as u32
                || row.dwRemoteAddr == 0
                || row.dwRemotePort == 0
            {
                continue;
            }
            let remote_ip = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
            let remote_port = u16::from_be(row.dwRemotePort as u16);
            endpoints.push(RemoteEndpoint {
                pid,
                proto: TransportProto::Tcp,
                remote_ip,
                remote_port,
            });
        }
        Ok(endpoints)
    }

    fn best_interface_for(&self, dest: IpAddr) -> io::Result<u32> {
        let mut best_if_index: u32 = 0;
        let err = match dest {
            IpAddr::V4(v4) => {
                // SAFETY: `SOCKADDR_IN` is POD and properly initialized with AF_INET and IPv4 address.
                let mut sa: SOCKADDR_IN = unsafe { zeroed() };
                sa.sin_family = AF_INET;
                sa.sin_addr = IN_ADDR {
                    S_un: windows::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                };
                // SAFETY: `sa` is valid `SOCKADDR_IN` cast to `*const SOCKADDR`.
                unsafe {
                    GetBestInterfaceEx(
                        (&raw const sa).cast::<SOCKADDR>(),
                        &mut best_if_index,
                    )
                }
            }
            IpAddr::V6(v6) => {
                // SAFETY: `SOCKADDR_IN6` is POD and properly initialized with AF_INET6 and IPv6 address.
                let mut sa6: SOCKADDR_IN6 = unsafe { zeroed() };
                sa6.sin6_family = AF_INET6;
                sa6.sin6_addr = IN6_ADDR {
                    u: windows::Win32::Networking::WinSock::IN6_ADDR_0 {
                        Byte: v6.octets(),
                    },
                };
                // SAFETY: `sa6` is valid `SOCKADDR_IN6` cast to `*const SOCKADDR`.
                unsafe {
                    GetBestInterfaceEx(
                        (&raw const sa6).cast::<SOCKADDR>(),
                        &mut best_if_index,
                    )
                }
            }
        };

        if err != 0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(best_if_index)
    }

    fn bounded_traceroute(
        &self,
        dest: IpAddr,
        max_ttl: u8,
    ) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>> {
        let IpAddr::V4(v4) = dest else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 traceroute is not yet supported",
            ));
        };

        let clamped_max = max_ttl.clamp(1, 30);
        let mut hops = Vec::with_capacity(clamped_max as usize);
        for ttl in 1..=clamped_max {
            match send_ipv4_echo(v4, 600, Some(ttl))? {
                Some((hop_ip, rtt, status)) => {
                    hops.push((ttl, Some(hop_ip), Some(rtt)));
                    if status == IP_SUCCESS || hop_ip == dest {
                        break;
                    }
                }
                None => {
                    hops.push((ttl, None, None));
                }
            }
        }
        Ok(hops)
    }

    fn ping_once(&self, dest: IpAddr, timeout_ms: u32) -> io::Result<Option<f32>> {
        let IpAddr::V4(v4) = dest else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 ICMP echo is not yet supported",
            ));
        };
        Ok(send_ipv4_echo(v4, timeout_ms, None)?.map(|(_, rtt, _)| rtt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_icmp_ping_loopback_and_best_interface() {
        let prober = WinNetworkProber;
        let rtt = prober
            .ping_once("127.0.0.1".parse().unwrap(), 1000)
            .expect("loopback ICMP ping should not fail");
        let rtt_ms = rtt.expect("loopback ICMP ping should return Some(rtt)");
        assert!(rtt_ms < 100.0, "loopback RTT should be < 100ms, got {rtt_ms}");

        let idx = prober
            .best_interface_for("1.1.1.1".parse().unwrap())
            .expect("GetBestInterfaceEx should return interface index");
        assert!(idx > 0, "best interface index should be > 0, got {idx}");
    }
}
