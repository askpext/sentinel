use sentinel_core::{
    ai::{Config, analyze},
    scan,
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};
#[tokio::test]
async fn only_compact_dossier_and_note_leave_the_machine() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("sample");
    std::fs::write(
        &path,
        b"UNIQUE_PRIVATE_CONTENT\0https://example.invalid/test\0",
    )
    .unwrap();
    let r = scan(path).unwrap();
    for anthropic in [false, true] {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/v1", server.local_addr().unwrap());
        let worker = thread::spawn(move || {
            let (mut socket, _) = server.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut input = BufReader::new(&socket);
            let mut len = 0;
            for line in input.by_ref().lines() {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                if let Some(n) = line.to_lowercase().strip_prefix("content-length: ") {
                    len = n.parse::<usize>().unwrap()
                }
            }
            let mut payload = vec![0; len];
            input.read_exact(&mut payload).unwrap();
            let result=json!({"verdict_summary":"one URL","suspicious_mismatches":[],"red_flags":[],"false_positive_notes":[],"recommended_action":"ask publisher"}).to_string();
            let response = if anthropic {
                json!({"content":[{"text":result}]})
            } else {
                json!({"choices":[{"message":{"content":result}}]})
            }
            .to_string();
            write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",response.len(),response).unwrap();
            String::from_utf8(payload).unwrap()
        });
        let a = analyze(
            &r,
            Config {
                base,
                model: "fixture".into(),
                key: "private-key".into(),
                anthropic,
            },
            "PDF reader",
        )
        .await
        .unwrap();
        assert_eq!(a.verdict_summary, "one URL");
        let payload = worker.join().unwrap();
        assert!(!payload.contains("UNIQUE_PRIVATE_CONTENT") && !payload.contains("private-key"));
        for private in ["example.invalid", r.sha256.as_str(), "sample", "@0x"] {
            assert!(!payload.contains(private));
        }
        let v: Value = serde_json::from_str(&payload).unwrap();
        let u = v["messages"].as_array().unwrap().last().unwrap();
        let text: Value = serde_json::from_str(u["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            text,
            json!({"dossier":serde_json::from_str::<Value>(&r.analyst_dossier()).unwrap(),"note":"PDF reader"})
        )
    }
}
