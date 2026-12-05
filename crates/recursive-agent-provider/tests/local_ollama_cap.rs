//! Opt-in real local engine witness, not a campaign permission or smoke default.
use std::{fs, time::Duration};

use recursive_agent_provider::{
    CompletionBackend, CompletionRequestV1, HttpCompletionBackend, ProviderSpecV1,
    ValidatedEndpoint,
};

#[test]
#[ignore = "requires the pinned credential-free Ollama in a disposable loopback-only namespace"]
fn local_ollama_native_completion_enforces_the_requested_cap(
) -> Result<(), Box<dyn std::error::Error>> {
    let host_namespace = std::env::var("HOST_NETNS")?;
    let own_namespace = fs::read_link("/proc/self/ns/net")?;
    assert_ne!(own_namespace.to_str(), Some(host_namespace.as_str()));
    assert!(fs::read_to_string("/proc/net/dev")?
        .lines()
        .skip(2)
        .all(|row| row
            .split_once(':')
            .is_some_and(|(name, _)| name.trim() == "lo")));

    let model = "qwen2.5-coder:1.5b";
    let backend = HttpCompletionBackend::new(Duration::from_secs(40))?;
    let provider = ProviderSpecV1::Ollama {
        base_url: ValidatedEndpoint::try_new("http://127.0.0.1:15438/")?,
        model: model.into(),
    };
    for cap in [8, 32] {
        let result = backend.complete(&CompletionRequestV1 {
            provider: provider.clone(),
            prompt: "Write the positive integers 1 through 1000, separated by commas, without explanations. Begin the list now.".into(),
            max_tokens: Some(cap),
        })?;
        assert_eq!(result.raw["model"], model);
        assert_eq!(result.raw["done"], true);
        assert_eq!(result.raw["done_reason"], "length");
        assert_eq!(result.raw["eval_count"], cap);
        assert!(!result.text.trim().is_empty());
        println!("native requested cap={cap}; runtime eval_count={cap}; done_reason=length");
    }
    Ok(())
}
