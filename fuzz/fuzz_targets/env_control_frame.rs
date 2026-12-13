#![no_main]

use axp_env_agent::protocol::{
    AgentHello, AgentMessage, AgentRequest, StreamAuthFrame, VmBootConfig,
    decode_control_frame_capped, decode_frame,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_control_frame_capped(data, false);
    let _ = decode_control_frame_capped(data, true);
    let _ = decode_frame::<AgentHello>(data);
    let _ = decode_frame::<AgentMessage>(data);
    let _ = decode_frame::<AgentRequest>(data);
    let _ = decode_frame::<StreamAuthFrame>(data);
    let _ = decode_frame::<VmBootConfig>(data);
});
