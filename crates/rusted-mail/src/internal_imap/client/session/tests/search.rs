// IMAP session: search.

#[tokio::test]
async fn test_session_search() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move { session.search(SearchQuery::subject("test")).await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io.write_all(b"* SEARCH 1 2 3\r\n").await.unwrap();
    server_io
        .write_all(format!("{tag} OK SEARCH completed\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap(), vec![1, 2, 3]);
}

#[tokio::test]
async fn test_session_uid_search() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move { session.uid_search(SearchQuery::subject("t")).await });
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("UID SEARCH"));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io.write_all(b"* SEARCH 4 5 6\r\n").await.unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap(), vec![4, 5, 6]);
}

#[tokio::test]
async fn test_session_uid_search_raw() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move { session.uid_search_raw("UID 10:*").await });
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("UID SEARCH UID 10:*"));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io.write_all(b"* SEARCH 10 11\r\n").await.unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap(), vec![10, 11]);
}

#[tokio::test]
async fn test_session_uid_sort_supported() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        sort: true,
        ..Default::default()
    };
    let mut session = selected_session_with_caps(client_io, caps);
    let task = tokio::spawn(async move {
        session
            .uid_sort("REVERSE DATE", "UTF-8", SearchQuery::new(SearchKey::All))
            .await
    });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("UID SORT (REVERSE DATE) UTF-8 ALL"));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io.write_all(b"* SORT 30 20 10\r\n").await.unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap(), vec![30, 20, 10]);
}

#[tokio::test]
async fn test_session_uid_sort_requires_capability() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    match session
        .uid_sort("DATE", "UTF-8", SearchQuery::new(SearchKey::All))
        .await
    {
        Err(ClientError::UnsupportedCapability("SORT")) => {}
        _ => panic!("unexpected variant"),
    }
}

#[tokio::test]
async fn test_session_uid_thread_supported() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        thread: true,
        ..Default::default()
    };
    let mut session = selected_session_with_caps(client_io, caps);
    let task = tokio::spawn(async move {
        session
            .uid_thread("REFERENCES", "UTF-8", SearchQuery::new(SearchKey::All))
            .await
    });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("UID THREAD REFERENCES UTF-8 ALL"));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io
        .write_all(b"* THREAD (30)(20 10 (8 7))\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap(), "(30)(20 10 (8 7))");
}

#[tokio::test]
async fn test_session_uid_thread_requires_capability() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    match session
        .uid_thread("REFERENCES", "UTF-8", SearchQuery::new(SearchKey::All))
        .await
    {
        Err(ClientError::UnsupportedCapability("THREAD")) => {}
        _ => panic!("unexpected variant"),
    }
}

#[tokio::test]
async fn test_session_search_failure() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move { session.search(SearchQuery::subject("t")).await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} NO failed\r\n").as_bytes())
        .await
        .unwrap();
    assert!(task.await.unwrap().is_err());
}

#[tokio::test]
async fn test_session_run_search_multiple_events() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move { session.search(SearchQuery::subject("t")).await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io.write_all(b"* SEARCH 1 2\r\n").await.unwrap();
    server_io.write_all(b"* SEARCH 3 4\r\n").await.unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap(), vec![1, 2, 3, 4]);
}


#[tokio::test]
async fn test_search_accepts_modseq_suffix() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let server = async {
        let command = read_command(&mut server_io).await;
        let tag = command.split_whitespace().next().unwrap();
        let reply = format!("* SEARCH 2 5 (MODSEQ 917162500)\r\n{tag} OK done\r\n");
        server_io.write_all(reply.as_bytes()).await.unwrap();
    };
    let (result, ()) = tokio::join!(session.uid_search_raw("MODSEQ 620162338"), server);
    assert_eq!(result.unwrap(), [2, 5]);
}

#[tokio::test]
async fn test_non_ascii_search_is_sent_as_literal() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let server = async {
        let command = read_command(&mut server_io).await;
        assert_eq!(command, "A0001 UID SEARCH CHARSET UTF-8 SUBJECT {12}\r\n");
        server_io.write_all(b"+ go ahead\r\n").await.unwrap();
        assert_eq!(read_command(&mut server_io).await, "привіт\r\n");
        server_io
            .write_all(b"* SEARCH 4\r\nA0001 OK done\r\n")
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(session.uid_search(SearchQuery::subject("привіт")), server);
    assert_eq!(result.unwrap(), [4]);
}
