//! 账本：来源字典 → 通道字典。记每个来源、每条通道的 ip / 建连时间 / 状态 / 进度 / 速度。
//! 只存元数据；活的 H1Channel 由通道任务自己持有。
//! 第一期只建账不用调度；速度/空闲/补拨等字段给第二期 1.5 秒循环用，先留。
#![allow(dead_code)]

use std::collections::HashMap;

/// 通道状态。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// 正在跑片。
    Busy,
    /// 空闲待派。
    Idle,
    /// 已死（失败/零速），不再派片，仅留记忆供补拨。
    Dead,
}

/// 一条通道的元数据。
#[derive(Clone, Debug)]
pub struct Channel {
    pub id: u32,
    /// 探测/建连时用的 IP（补拨就指定它）。
    pub ip: String,
    /// 建连毫秒。
    pub dial_ms: u64,
    /// 爬坡：建连到首字节的毫秒（未知填 0）。
    pub ramp_ms: u64,
    pub state: State,
    /// 累计已传字节。
    pub sent: u64,
    /// 最近 1.5 秒区间速度（字节/秒）。
    pub speed: f64,
}

/// 一个来源（一个镜像域名，或"直连"）。
#[derive(Debug)]
pub struct Source {
    pub host: String,
    /// 拼好的下载地址。
    pub url: String,
    /// 下一个通道 id：0 给探测赢家，之后从 1 递增。
    pub next_id: u32,
    /// 同来源平均速度（未建通道 ect 用）。
    pub avg_speed: f64,
    pub channels: HashMap<u32, Channel>,
}

impl Source {
    pub fn new(host: String, url: String) -> Self {
        Self {
            host,
            url,
            next_id: 1,
            avg_speed: 0.0,
            channels: HashMap::new(),
        }
    }

    /// 登记一条通道，返回它的 id。首条传 id=0（赢家）。
    pub fn add_channel(&mut self, id: u32, ip: String, dial_ms: u64, ramp_ms: u64) -> u32 {
        self.channels.insert(
            id,
            Channel {
                id,
                ip,
                dial_ms,
                ramp_ms,
                state: State::Idle,
                sent: 0,
                speed: 0.0,
            },
        );
        if id + 1 > self.next_id {
            self.next_id = id + 1;
        }
        id
    }

    /// 取一条空闲通道的 id。
    pub fn idle_channel(&self) -> Option<u32> {
        self.channels
            .values()
            .find(|c| c.state == State::Idle)
            .map(|c| c.id)
    }

    /// 来源是否还有活着的通道。
    pub fn has_alive(&self) -> bool {
        self.channels.values().any(|c| c.state != State::Dead)
    }
}

/// 整个账本。
#[derive(Debug, Default)]
pub struct Registry {
    pub sources: HashMap<String, Source>,
}

impl Registry {
    pub fn insert(&mut self, src: Source) {
        self.sources.insert(src.host.clone(), src);
    }

    pub fn source(&mut self, host: &str) -> Option<&mut Source> {
        self.sources.get_mut(host)
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_registry.rs"]
mod tests;
