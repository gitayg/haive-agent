use super::*;

#[test]
fn a_command_line_reads_back_as_it_was_written() {
    for a in ["--relay", "https://hub.example.com", "the office PC", "", r"C:\a b\", r#"say "hi""#, r#"x\"y"#, r"\\srv\share", "tab\there"] {
        let l = command_line(r"C:\Program Files\IT-AI\it-ai.exe", &["--name".into(), a.into(), "z".into()]);
        assert_eq!(split_line(&l), [r"C:\Program Files\IT-AI\it-ai.exe", RUN, "--name", a, "z"], "{l}");
    }
}

#[test]
fn an_older_autostart_line_is_read() {
    assert_eq!(split_line(r#""C:\Users\it\it-ai-77.exe" "--relay" "https://h" "--name" "atom" "--background""#), [r"C:\Users\it\it-ai-77.exe", "--relay", "https://h", "--name", "atom", "--background"]);
    assert_eq!(split_line("--relay https://h  --name atom "), ["--relay", "https://h", "--name", "atom"]);
}

#[test]
fn only_agents_are_agents() {
    assert!(is_agent_name("it-ai.exe") && is_agent_name("IT-AI-2231.exe") && is_agent_name("it-ai-windows.exe"));
    assert!(!is_agent_name("it-ai-mcp.exe") && !is_agent_name("itai.exe") && !is_agent_name("itai_helper.exe") && !is_agent_name("it-ai.txt"));
}

#[test]
fn an_older_agent_cannot_be_the_service() {
    assert!(can_be_service(b"\0\0--service-run\0") && !can_be_service(b"\0--screen-helper\0") && !can_be_service(b""));
}
