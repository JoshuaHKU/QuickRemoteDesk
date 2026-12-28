# mio 1.0.3 with one change

`client/Cargo.toml` puts this copy in the place of the published mio 1.0.3 (`[patch.crates-io]`), so it is
used by tokio and everything that is built on it.

On Windows a program that we start (`std::process::Command`) gets every handle that is marked to be
inherited, and mio 1.0.3 creates its sockets like that. As long as such a program runs, a connection that
we closed stays open for the other end, and the port of a closed listener stays taken. Changed, on Windows
only: `new_socket` in `src/sys/windows/net.rs` and `accept` in `src/sys/windows/tcp.rs`. The examples and
the development dependencies were left out.

The tests are `qrd_inherit_tests` in `client/libs/hbb_common/src/tcp.rs`. mio 1.2.1 and later create their
sockets without the mark; with a newer mio this copy can go if those tests still pass (accepted sockets).

这是发布版 mio 1.0.3，只改了 Windows 上的两处：新建和接受的套接字不再被我们启动的程序继承。否则程序运行
期间，我们已关闭的连接对方看不到关闭，监听端口也一直被占用。另外去掉了示例和开发依赖。以后升级 mio 时，上面的测试仍通过就可以删掉
这份副本。
