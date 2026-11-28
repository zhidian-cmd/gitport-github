//! 震荡率探针：同一套 EWMV 公式喂三种到达模式，看 CV 到底在测什么。
//!
//! 运行：cargo test --test probe_volatility -- --nocapture

/// EWMV 参数（照 v4 规格：速度 α=0.2，方差 β=0.15；间隔下限 1ms）
const ALPHA: f64 = 0.2;
const BETA: f64 = 0.15;
const FLOOR_MS: f64 = 1.0;
const K: f64 = 1.5;

const KB64: f64 = 65_536.0;

/// 一条到达序列：(字节数, 与上一块的间隔 ms)
type Seq = Vec<(f64, f64)>;

/// 均匀满速：12.5MB/s，64KB 一帧 → 5.2ms 一帧，500ms 共约 96 帧
fn uniform() -> Seq {
    (0..96).map(|_| (KB64, 5.2)).collect()
}

/// 合法突发：运行时按 4 帧一批交付。批内 0.1ms，批间约 20.5ms。
/// 总字节不变、总时间不变 —— 这是健康的 12.5MB/s 通道。
fn bursty() -> Seq {
    let mut v = Vec::new();
    for _ in 0..24 {
        v.push((KB64, 0.1));
        v.push((KB64, 0.1));
        v.push((KB64, 0.1));
        v.push((KB64, 20.5));
    }
    v
}

/// QoS 限速：4KB / 50ms，匀速被压到 0.08MB/s
fn throttled() -> Seq {
    (0..10).map(|_| (4096.0, 50.0)).collect()
}

/// 照 v4 的公式跑：EMA 均值 → 偏差平方 → EWMV → σ → CV → Penalty
fn eval(name: &str, seq: &Seq) {
    let mut mean = 0.0f64;
    let mut var = 0.0f64;
    let mut first = true;
    let mut sum_size = 0.0f64;
    let mut sum_gap = 0.0f64;

    for &(size, gap) in seq {
        let g = gap.max(FLOOR_MS);
        let instant = size / g;
        sum_size += size;
        sum_gap += g;
        if first {
            mean = instant;
            first = false;
            continue;
        }
        let d = instant - mean;
        mean = mean * (1.0 - ALPHA) + instant * ALPHA;
        var = var * (1.0 - BETA) + d * d * BETA;
    }

    let sigma = var.sqrt();
    let cv = if mean > 0.0 { sigma / mean } else { 0.0 };
    let penalty = 1.0 + K * cv;
    let agg = sum_size / sum_gap; // 真实的 ΣS/ΣT
    println!(
        "[{name}] ΣS/ΣT={agg:>9.1} B/ms | EMA均值={mean:>9.1} | σ={sigma:>9.1} | CV={cv:>6.2} | Penalty={penalty:>5.2}"
    );
}

#[test]
fn volatility_probe() {
    println!("--- 三通道 500ms 内的到达模式 ---");
    eval("A 均匀满速 12.5MB/s", &uniform());
    eval("B 批量突发 12.5MB/s", &bursty());
    eval("C QoS限速 0.08MB/s ", &throttled());

    // 三条的真实速率
    for (n, s) in [("A", uniform()), ("B", bursty()), ("C", throttled())] {
        let sz: f64 = s.iter().map(|x| x.0).sum();
        let gp: f64 = s.iter().map(|x| x.1.max(FLOOR_MS)).sum();
        println!("[{n}] 总字节={sz:>9.0} 总时长={gp:>7.1}ms 真实速率={:.1} B/ms", sz / gp);
    }

    println!("\n--- A 与 B 是同一个通道的两种交付形态（速率完全相同）---");
    let a = uniform();
    let b = bursty();
    let sz_a: f64 = a.iter().map(|x| x.0).sum();
    let gp_a: f64 = a.iter().map(|x| x.1.max(FLOOR_MS)).sum();
    let sz_b: f64 = b.iter().map(|x| x.0).sum();
    let gp_b: f64 = b.iter().map(|x| x.1.max(FLOOR_MS)).sum();
    println!("A: {sz_a:.0}B / {gp_a:.1}ms = {:.1} B/ms", sz_a / gp_a);
    println!("B: {sz_b:.0}B / {gp_b:.1}ms = {:.1} B/ms", sz_b / gp_b);
}
