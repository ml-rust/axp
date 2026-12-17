#![allow(missing_docs)]
//! Schema conformance tests for `schemas/v1.0/` and `schemas/v0.2/`.
//!
//! The schemas are the published promise. These tests run them with a JSON Schema
//! engine against requests, responses and events of the real server.

mod events;
mod requests;
mod shape;
mod support;
mod v02;
