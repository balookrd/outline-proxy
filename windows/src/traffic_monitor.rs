use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Monitors live transmitted and received network bytes using Win32 IP Helper API.
pub struct TrafficMonitor {
    is_tracking: AtomicBool,
    is_tun: AtomicBool,
    base_tx: AtomicU64,
    base_rx: AtomicU64,
}

impl Default for TrafficMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficMonitor {
    pub fn new() -> Self {
        Self {
            is_tracking: AtomicBool::new(false),
            is_tun: AtomicBool::new(false),
            base_tx: AtomicU64::new(0),
            base_rx: AtomicU64::new(0),
        }
    }

    /// Starts tracking from the current network interface baseline.
    pub fn start(&self, is_tun: bool) {
        self.is_tun.store(is_tun, Ordering::Relaxed);
        let (tx, rx) = read_system_traffic_bytes(is_tun);
        self.base_tx.store(tx, Ordering::Relaxed);
        self.base_rx.store(rx, Ordering::Relaxed);
        self.is_tracking.store(true, Ordering::Relaxed);
    }

    /// Stops tracking and clears baselines.
    pub fn stop(&self) {
        self.is_tracking.store(false, Ordering::Relaxed);
        self.base_tx.store(0, Ordering::Relaxed);
        self.base_rx.store(0, Ordering::Relaxed);
    }

    /// Returns (tx_bytes, rx_bytes) transmitted/received since tracking started.
    pub fn current_bytes(&self) -> (u64, u64) {
        if !self.is_tracking.load(Ordering::Relaxed) {
            return (0, 0);
        }
        let is_tun = self.is_tun.load(Ordering::Relaxed);
        let (now_tx, now_rx) = read_system_traffic_bytes(is_tun);
        let base_tx = self.base_tx.load(Ordering::Relaxed);
        let base_rx = self.base_rx.load(Ordering::Relaxed);
        let tx = now_tx.saturating_sub(base_tx);
        let rx = now_rx.saturating_sub(base_rx);
        (tx, rx)
    }
}

/// Snapshot of a single interface row from `GetIfTable2`.
#[derive(Debug, Clone)]
pub struct IfRow {
    pub alias: String,
    pub description: String,
    pub oper_status: i32,
    pub if_type: u32,
    pub tx: u64,
    pub rx: u64,
}

/// Sums interface counters according to the active proxy mode.
///
/// In TUN mode only the dedicated Outline/Wintun adapter is counted. If it has
/// not appeared yet, the result is `(0, 0)` instead of falling back to physical
/// interfaces: otherwise the baseline captured before the adapter exists would
/// belong to a different interface set, and the delta would underflow to zero.
/// In SOCKS5 mode all active non-loopback interfaces are summed.
pub fn sum_traffic(rows: &[IfRow], target_is_tun: bool) -> (u64, u64) {
    let mut total_tx: u64 = 0;
    let mut total_rx: u64 = 0;

    if target_is_tun {
        for row in rows {
            let is_tun = row.alias.contains("Outline")
                || row.alias.contains("Wintun")
                || row.description.contains("Outline")
                || row.description.contains("Wintun");
            if is_tun {
                total_tx += row.tx;
                total_rx += row.rx;
            }
        }
    } else {
        for row in rows {
            // OperStatus Up == 1, Loopback == 24
            if row.oper_status == 1 && row.if_type != 24 {
                total_tx += row.tx;
                total_rx += row.rx;
            }
        }
    }

    (total_tx, total_rx)
}

/// Reads total interface bytes via GetIfTable2 on Windows.
pub fn read_system_traffic_bytes(target_is_tun: bool) -> (u64, u64) {
    #[cfg(target_os = "windows")]
    // SAFETY: GetIfTable2 returns an owned table pointer that is checked and
    // freed with FreeMibTable; slice length uses the reported NumEntries.
    unsafe {
        use windows_sys::Win32::NetworkManagement::IpHelper::*;
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr) != 0 || table_ptr.is_null() {
            return (0, 0);
        }

        let num_entries = (*table_ptr).NumEntries as usize;
        let raw_rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), num_entries);
        let rows: Vec<IfRow> = raw_rows
            .iter()
            .map(|row| IfRow {
                alias: String::from_utf16_lossy(&row.Alias),
                description: String::from_utf16_lossy(&row.Description),
                oper_status: row.OperStatus,
                if_type: row.Type,
                tx: row.OutOctets,
                rx: row.InOctets,
            })
            .collect();

        FreeMibTable(table_ptr as *const std::ffi::c_void);
        sum_traffic(&rows, target_is_tun)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = target_is_tun;
        (0, 0)
    }
}
