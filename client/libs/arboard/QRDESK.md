# arboard at rustdesk-org/arboard c7d5781f, with changes on Linux

`client/Cargo.toml` uses this copy. Every change is marked `QRDESK`. The reasons are in doc 89e, section
3.4 D, and in the review of that step.

One connection for the whole process, which could break for good (`src/platform/linux/x11.rs`):

1. `Clipboard::new`: if the thread of the shared connection has ended, make a new one. Upstream hands out
   the broken one until the program is started again.
2. `Drop`: only the holder of the shared one may take it down. Upstream goes by the number of holders, and
   the last holders of the old one would take the new one away.

An X server that takes the connection and says nothing (`src/platform/linux/qrd_connect.rs`, new, and
`x11.rs`):

3. Connections are made by `qrd_connect::connect`, which ends at a given time; `CONNECT_LIMIT` is 3 seconds.
   The limit also covers reading and writing, until `without_limit()` or a new `set_until()`. Requests are
   sent without `SIGPIPE`, which would end a program whose `main` is not Rust's. For this `libc` and
   `socket2` are dependencies now. The module is public: our listener uses it too.
4. The owner of the clipboard is asked for over the connection of the reader, which has the limit. On a
   `Clipboard` whose shared connection broke, reading is an error.

A program that does not answer (`x11.rs`):

5. No answer, or an answer that stops, is `Error::Unknown` with its own text. Upstream says
   `ContentNotAvailable`, the same as for a format that is not there.
6. While an answer comes in pieces, the limit is 2 seconds from the last piece. Upstream: 10 ms.
7. One read ends after 10 seconds at most, whatever comes.
8. New: `Clipboard::qrd_get_formats(formats, until)`. It asks first which formats there are, reads only
   those, stops at the first that is not answered, and returns both what it has read and the first error.
   A format whose content makes no sense (HTML that is not UTF-8) is left out and is no error. Which errors
   those are is listed in `qrd_is_unreadable`; a broken connection is not one of them.
   On Wayland it reads one format after the other and has no limit in time.
9. The answer to `TARGETS` is a list of atoms and is read as one.

Writing (`x11.rs`):

10. `write`: the content is set before we become the owner, and nobody reads it in between. Upstream did it
    the other way round, and whoever asked at once got the old content.
11. `SelectionClear` does not take the content away if we own the clipboard again by then, or if a write
    came while the server was asked. No lock is held while it is asked. If it does not say who the owner is,
    the content stays, and it is asked again when it answers again.

Serving other programs, on a server that is slow or stops (`serve_requests` in `x11.rs`). Upstream waits for
ever. The times are `SERVE_TIMES` in `qrd_connect.rs`; only tests can change them, by calling
`set_serve_times_for_tests`. No variable of the environment does.

12. After 10 seconds without an event the server itself is asked a question. If it answers, it is just quiet.
    If not within 2 seconds, it is asked again. Serving ends when nothing has come from the server for 30
    seconds and at least three questions in a row were left unanswered.
13. Handling an event has its own time, however little was left of the wait before it: 30 seconds for each
    answer of the server that it needs.
14. Writing has no fixed end. It fails when the server has taken nothing for 30 seconds
    (`set_write_patience`). Part of a request may have gone out by then, so the connection is shut at once and
    never used again. A wait to read that ends does no harm, and the connection goes on.
15. However serving ends, the connection is shut (`shut`), although clipboards may still hold it. Otherwise the
    server would take us for the owner of the clipboard, and other programs would get no answer. The next
    `Clipboard::new` makes a new connection (1). What was written while the server did not answer is lost
    then.
16. `Drop` of the last holder does the handover to the clipboard manager in a thread of its own, without the
    global lock, and waits 3 seconds for it at most (`TEARDOWN_LIMIT`).

The sources are otherwise as upstream wrote them, tabs included. The examples and the development
dependencies were left out, so the tests in `src/lib.rs`, which would use the clipboard of whoever runs them,
do not build here. The tests of the changes are in `client/src/qrd_x11_clipboard.rs`; they need Xvfb and
xclip: `qrd_new_x_server_can_be_read_and_written` (1, 2), `qrd_silent_server_is_an_error_and_holds_no_lock`
(3), `qrd_text_in_slow_pieces_is_read` (6), `qrd_silent_program_is_an_error_and_blocks_no_write` (5, 7, 8),
`qrd_told_of_a_write_reads_that_write` (10), `qrd_hung_clipboard_is_dropped_in_a_limited_time` (16),
`qrd_write_while_the_owner_is_asked_about_is_not_held_up` (11).

Those with a server of our own, which is slow or stops, are in `client/src/qrd_x11_stall_tests.rs`:
`qrd_content_stays_while_the_owner_is_not_known` (11), `qrd_server_that_stops_for_three_seconds_is_kept` (12),
`qrd_large_paste_after_a_long_quiet_arrives` (13), `qrd_slow_paste_goes_on_as_long_as_it_moves` and
`qrd_paste_that_stops_halfway_ends_the_connection` (14), `qrd_server_that_stops_for_good_loses_the_connection`
(3, 12, 15).

---

这是 rustdesk-org/arboard 的 c7d5781f，改了 Linux 部分，每处都标了 `QRDESK`。原因见文档 89e 第 3.4 节 D 和那一步的审查。

整个进程共用一条连接，断了就再也不能用（`src/platform/linux/x11.rs`）：

1. `Clipboard::new`：共用连接的线程已经结束时，新建一条。上游一直给出坏的那条，直到程序重启。
2. `Drop`：只有持有共用那一份的，才可以把它收掉。上游只看持有者的数目，旧的那份剩下最后几个持有者时，会把新的收走。

X 服务器接受连接却不说话（新文件 `src/platform/linux/qrd_connect.rs`，以及 `x11.rs`）：

3. 连接改由 `qrd_connect::connect` 建立，到给定的时间为止；`CONNECT_LIMIT` 是 3 秒。调用 `without_limit()` 或重新
   `set_until()` 之前，这个时限也管读和写。发送时不产生 `SIGPIPE`，否则 `main` 不是 Rust 的程序会被它结束。
   因此多了 `libc`、`socket2` 两个依赖。这个模块是公开的，我们的监听也用它。
4. 剪贴板归谁所有，改由读取用的那条连接去问，它有时限。共用连接已断的 `Clipboard`，读取直接报错。

程序不回答（`x11.rs`）：

5. 不回答，或者答到一半停下，是 `Error::Unknown`，各有说明。上游报 `ContentNotAvailable`，与“没有这种格式”分不开。
6. 内容分段到来时，时限从最后一段算起，2 秒。上游是 10 毫秒。
7. 一次读取最多 10 秒，不管来的是什么。
8. 新增 `Clipboard::qrd_get_formats(formats, until)`：先问有哪些格式，只读这些；遇到第一个不回答的就停；
   已读到的内容和第一个错误一起返回。
   内容不合规的格式（如不是 UTF-8 的网页格式）跳过，不算错误；哪些算，逐个列在 `qrd_is_unreadable` 里，连接断开不算。
   在 Wayland 上逐个格式读，没有时限。
9. `TARGETS` 的回答是一串 atom，按这样读。

写入（`x11.rs`）：

10. `write`：先放好内容再宣布拥有，中间谁也读不到。上游次序相反，立刻来问的会拿到旧内容。
11. 处理 `SelectionClear` 时，如果这时剪贴板又归我们所有，或者问服务器期间来了一次写入，就不清掉内容。问的时候不占锁。
    服务器没说归谁，就保留内容，等它恢复回答后再问一次。

服务器很慢或停住时，怎样为别的程序服务（`x11.rs` 的 `serve_requests`）。上游会永远等下去。各个时间是 `qrd_connect.rs`
里的 `SERVE_TIMES`，只有测试能改（调用 `set_serve_times_for_tests`），环境变量改不了。

12. 10 秒没有事件，就问服务器本身一个问题。答了，就只是安静；2 秒内没答，就再问。服务器 30 秒没有任何动静，并且至少连续
    三次没有回答，服务才结束。
13. 处理一个事件有自己的时间，与之前的等待还剩多少无关：其中需要服务器回答的，每次 30 秒。
14. 写入没有固定的终点，服务器连续 30 秒什么都没收走才算失败（`set_write_patience`）。这时请求可能只发出了一部分，所以连接
    立即关掉，不再使用。等着读而超时没有害处，连接照常用。
15. 服务不管怎样结束，都关掉连接（`shut`），即使还有剪贴板对象持有它。否则服务器一直认为剪贴板归我们，别的程序得不到回答。
    下一次 `Clipboard::new` 建新连接（第 1 条）。服务器不回答期间写入的内容，这时就丢了。
16. 最后一个持有者 `Drop` 时，向剪贴板管理器的交接在单独的线程里做，不占全局锁，最多等 3 秒（`TEARDOWN_LIMIT`）。

其余源码保持上游原样（包括制表符）；去掉了示例和开发依赖，所以 `src/lib.rs` 里的测试在这里编不过，它们会用到运行者
自己的剪贴板。验证这些改动的测试在 `client/src/qrd_x11_clipboard.rs`（需要 Xvfb 和 xclip）和
`client/src/qrd_x11_stall_tests.rs`（用自己写的假服务器），名称与对应的条目见上面英文部分。
