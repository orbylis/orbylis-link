// The held messages and the private files, what tailscaled says (from a stand-in `tailscale`), and calls to another
// computer (an HTTP server in this process).
using OrbylisLink;

[CCode (cname = "g_assert_cmpint", cheader_filename = "glib.h")]
extern void assert_cmpint64 (int64 n1, CompareOperator cmp, int64 n2);

// Each case gets an empty folder of its own, gone afterwards
string dir;
string old_path;

void set_up (void* fixture) {
    try {
        dir = DirUtils.make_tmp ("orbylis-link-XXXXXX");
    } catch (FileError e) {
        assert_no_error (e);
    }
    old_path = Environment.get_variable ("PATH");
}

void tear_down (void* fixture) {
    Environment.set_variable ("PATH", old_path, true);
    try {
        var folder = Dir.open (dir);
        unowned string? name;
        while ((name = folder.read_name ()) != null) {
            FileUtils.remove (Path.build_filename (dir, name));
        }
    } catch (FileError e) {
        assert_no_error (e);
    }
    DirUtils.remove (dir);
}

void write_file (string path, string text) {
    try {
        FileUtils.set_contents (path, text);
    } catch (FileError e) {
        assert_no_error (e);
    }
}

Envelope envelope (string id, string to, int64 now) {
    var keys = KeyPair.sealing ();
    try {
        var made = Envelope.seal ("x", to, "link", keys.public_key, keys.secret_key, now);
        made.id = id;
        return made;
    } catch (LinkError e) {
        error ("%s", e.message);
    }
}

string[] collected (Mailbox box, string device) {
    string[] ids = {};
    try {
        foreach (var element in parse_object (box.collect (device)).get_array_member ("messages").get_elements ()) {
            ids += str (element.get_object (), "id");
        }
    } catch (LinkError e) {
        assert_no_error (e);
    }
    return ids;
}

bool put (Mailbox box, Envelope message, string sender, int64 now) {
    try {
        box.put (message, sender, now);
        return true;
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
        return false;
    }
}

void test_mailbox_keeps () {
    var path = Path.build_filename (dir, "held.json");
    var box = new Mailbox (path);
    box.load (1000);
    assert_cmpint (box.size, CompareOperator.EQ, 0);

    assert_true (put (box, envelope ("aaaaaaaaaaaaaaaa", "phone", 1000), "one", 1000));
    assert_true (put (box, envelope ("bbbbbbbbbbbbbbbb", "laptop", 1000), "one", 1000));
    // The same message again is not held twice
    assert_true (put (box, envelope ("aaaaaaaaaaaaaaaa", "phone", 1000), "two", 1000));
    assert_cmpint (box.size, CompareOperator.EQ, 2);
    assert_cmpstrv (collected (box, "phone"), { "aaaaaaaaaaaaaaaa" });
    Posix.Stat status;
    assert_cmpint (Posix.stat (path, out status), CompareOperator.EQ, 0);
    assert_cmpuint ((uint) status.st_mode & 0777, CompareOperator.EQ, 0600);

    var again = new Mailbox (path);
    again.load (1000);
    assert_cmpint (again.size, CompareOperator.EQ, 2);
    // Only the device a message is for can say it has it
    again.acknowledge ("laptop", { "aaaaaaaaaaaaaaaa" });
    assert_cmpint (again.size, CompareOperator.EQ, 2);
    again.acknowledge ("phone", { "aaaaaaaaaaaaaaaa" });
    assert_cmpint (again.size, CompareOperator.EQ, 1);

    again.expire (1000 + MESSAGE_LIFETIME - 1);
    assert_cmpint (again.size, CompareOperator.EQ, 1);
    again.expire (1000 + MESSAGE_LIFETIME);
    assert_cmpint (again.size, CompareOperator.EQ, 0);
    var emptied = new Mailbox (path);
    emptied.load (1000);
    assert_cmpint (emptied.size, CompareOperator.EQ, 0);
}

void test_mailbox_limits () {
    var box = new Mailbox (Path.build_filename (dir, "held.json"));
    for (var i = 0; i < Mailbox.MAX_PER_SENDER; i++) {
        assert_true (put (box, envelope ("a-%016d".printf (i), "phone", 1000), "one", 1000));
    }
    assert_false (put (box, envelope ("one-too-many-0000", "phone", 1000), "one", 1000));
    for (var i = Mailbox.MAX_PER_SENDER; i < Mailbox.MAX_MESSAGES; i++) {
        assert_true (put (box, envelope ("b-%016d".printf (i), "phone", 1000), "sender-%d".printf (i), 1000));
    }
    assert_false (put (box, envelope ("over-the-total-00", "phone", 1000), "new", 1000));
    assert_cmpint (box.size, CompareOperator.EQ, Mailbox.MAX_MESSAGES);
}

void test_mailbox_bad_files () {
    var path = Path.build_filename (dir, "held.json");
    write_file (path, "not json");
    var box = new Mailbox (path);
    Test.expect_message (null, LogLevelFlags.LEVEL_WARNING, "*Could not read the held messages*");
    box.load (1000);
    Test.assert_expected_messages ();
    assert_cmpint (box.size, CompareOperator.EQ, 0);

    // Somewhere that can't be written: the message is still held while the program runs
    var lost = new Mailbox (Path.build_filename (dir, "missing", "held.json"));
    Test.expect_message (null, LogLevelFlags.LEVEL_WARNING, "*Could not keep the messages*");
    assert_true (put (lost, envelope ("aaaaaaaaaaaaaaaa", "phone", 1000), "one", 1000));
    Test.assert_expected_messages ();
    assert_cmpint (lost.size, CompareOperator.EQ, 1);
}

void test_private_files () {
    var path = Path.build_filename (dir, "key");
    try {
        save_private (path, "secret");
        string text;
        FileUtils.get_contents (path, out text);
        assert_cmpstr (text, CompareOperator.EQ, "secret");
    } catch (Error e) {
        assert_no_error (e);
    }
    Posix.Stat status;
    assert_cmpint (Posix.stat (path, out status), CompareOperator.EQ, 0);
    assert_cmpuint ((uint) status.st_mode & 0777, CompareOperator.EQ, 0600);
    assert_cmpint64 (unix_now (), CompareOperator.GT, 1700000000);
}

void refused_envelope (string json) {
    try {
        Envelope.read (parse_object (json), 1000);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.INVALID);
    }
}

void test_bad_input () {
    var keys = KeyPair.sealing ();
    try {
        sign ("body", "c2hvcnQ=");
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.INVALID);
    }
    try {
        Envelope.seal ("x", "phone", "link", "c2hvcnQ=", keys.secret_key, 1000);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.INVALID);
    }
    try {
        new Envelope ().open (keys.public_key, keys.secret_key);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.INVALID);
    }
    refused_envelope ("{\"id\":\"short\",\"to\":\"phone\",\"expires\":2000}");
    refused_envelope ("{\"id\":\"aaaaaaaaaaaaaaaa\",\"expires\":2000}");
    foreach (unowned var text in new string[] { "nope", "[1]", "" }) {
        try {
            parse_object (text);
            assert_not_reached ();
        } catch (LinkError e) {
            assert_true (e is LinkError.INVALID);
        }
    }
    try {
        var object = parse_object ("{\"s\":1,\"n\":\"1\",\"list\":[\"a\",2,\"b\"]}");
        assert_cmpstr (str (object, "s"), CompareOperator.EQ, "");
        assert_cmpstr (str (object, "absent"), CompareOperator.EQ, "");
        assert_cmpint64 (num (object, "n"), CompareOperator.EQ, 0);
        assert_cmpstrv (strings (object, "list"), { "a", "b" });
        assert_cmpint (strings (object, "s").length, CompareOperator.EQ, 0);
    } catch (LinkError e) {
        assert_no_error (e);
    }
}

// `tailscale` answers with these files
void fake_tailscale (string status, string whois) {
    write_file (Path.build_filename (dir, "status.json"), status);
    write_file (Path.build_filename (dir, "whois.json"), whois);
    var path = Path.build_filename (dir, "tailscale");
    write_file (path, "#!/bin/sh\n[ \"$1 $3\" = 'whois 100.64.0.9' ] && { echo 'no such peer' >&2; exit 1; }\n"
                 + "cat \"$(dirname \"$0\")/$1.json\"\n");
    FileUtils.chmod (path, 0700);
    Environment.set_variable ("PATH", dir + ":" + old_path, true);
}

const string STATUS = """{"BackendState":"%s",
 "User":{"5":{"LoginName":"kim@example.test"}},
 "Self":{"ID":"n1","HostName":"desk","DNSName":"desk.tail.example.","OS":"linux","UserID":5,
         "TailscaleIPs":["100.64.0.1","fd7a:115c:a1e0::1"],"Online":true,"KeyExpiry":"2030-01-02T03:04:05Z"},
 "Peer":{"k1":{"ID":"n3","HostName":"Zed","OS":"windows","Expired":true},
         "k2":{"ID":"n2","HostName":"abe","DNSName":"abe","UserID":6,"TailscaleIPs":["100.64.0.2"]}}}""";

void run_status (string backend, out Peer self, out string[] ips, out string state, out Gee.ArrayList<Peer> peers) {
    fake_tailscale (STATUS.printf (backend), "{}");
    var loop = new MainLoop ();
    Peer? me = null;
    string[] mine = {};
    var said = "";
    Gee.ArrayList<Peer>? others = null;
    new Tailnet ().status.begin ((object, result) => {
        try {
            others = ((Tailnet) object).status.end (result, out me, out mine, out said);
        } catch (Error e) {
            assert_no_error (e);
        }
        loop.quit ();
    });
    loop.run ();
    self = me;
    ips = mine;
    state = said;
    peers = others;
}

void test_tailnet_status () {
    Peer self;
    string[] ips;
    string state;
    Gee.ArrayList<Peer> peers;
    run_status ("Running", out self, out ips, out state, out peers);
    assert_cmpstr (state, CompareOperator.EQ, "Running");
    assert_cmpstr (self.id, CompareOperator.EQ, "n1");
    assert_cmpstr (self.dns_name, CompareOperator.EQ, "desk.tail.example");
    assert_cmpstr (self.user, CompareOperator.EQ, "kim@example.test");
    assert_cmpstr (self.ip, CompareOperator.EQ, "100.64.0.1");
    assert_true (self.online);
    assert_false (self.key_expired);
    assert_cmpint64 (self.key_expiry, CompareOperator.EQ, new DateTime.utc (2030, 1, 2, 3, 4, 5).to_unix ());
    assert_cmpstrv (ips, { "100.64.0.1", "fd7a:115c:a1e0::1" });
    // By name, whatever the case
    assert_cmpint (peers.size, CompareOperator.EQ, 2);
    assert_cmpstr (peers[0].name, CompareOperator.EQ, "abe");
    assert_cmpstr (peers[0].dns_name, CompareOperator.EQ, "abe");
    assert_cmpstr (peers[0].user, CompareOperator.EQ, "");
    assert_false (peers[0].online);
    assert_cmpstr (peers[1].name, CompareOperator.EQ, "Zed");
    assert_true (peers[1].key_expired);
    assert_cmpint64 (peers[1].key_expiry, CompareOperator.EQ, 0);

    run_status ("Stopped", out self, out ips, out state, out peers);
    assert_cmpint (ips.length, CompareOperator.EQ, 0);
}

Peer? whois (string answer, string address, out Error? failure) {
    fake_tailscale ("{}", answer);
    var loop = new MainLoop ();
    Peer? found = null;
    Error? problem = null;
    new Tailnet ().whois.begin (address, (object, result) => {
        try {
            found = ((Tailnet) object).whois.end (result);
        } catch (Error e) {
            problem = e;
        }
        loop.quit ();
    });
    loop.run ();
    failure = problem;
    return found;
}

void test_tailnet_whois () {
    Error? failure;
    var peer = whois ("""{"Node":{"StableID":"n2","ComputedName":"abe"},"UserProfile":{"LoginName":"kim@example.test"}}""",
                      "100.64.0.2", out failure);
    assert_true (failure == null);
    assert_cmpstr (peer.id, CompareOperator.EQ, "n2");
    assert_cmpstr (peer.name, CompareOperator.EQ, "abe");
    assert_cmpstr (peer.user, CompareOperator.EQ, "kim@example.test");

    foreach (unowned var answer in new string[] { "{}", """{"Node":{},"UserProfile":{}}""" }) {
        assert_null (whois (answer, "100.64.0.2", out failure));
        assert_true (failure is LinkError.REFUSED);
    }
    assert_null (whois ("{}", "100.64.0.9", out failure));
    assert_true (failure is LinkError.FAILED);
    assert_true ("tailscale whois: no such peer" in failure.message);
}

// The other computer: answers by method, and signs what call_signed asks for
class Other {
    public Soup.Server server = new Soup.Server (null);
    public uint16 port;
    public KeyPair keys = KeyPair.signing ();
    public string last_body = "";
    public string? last_signature = null;

    public Other () {
        server.add_handler (null, handle);
        try {
            server.listen_local (0, Soup.ServerListenOptions.IPV4_ONLY);
        } catch (Error e) {
            assert_no_error (e);
        }
        port = (uint16) server.get_uris ().data.get_port ();
    }

    private void handle (Soup.Server server, Soup.ServerMessage message, string path, HashTable<string, string>? query) {
        var bytes = message.get_request_body ().flatten ();
        var body = new StringBuilder ();
        body.append_len ((string) bytes.get_data (), bytes.length);
        last_body = body.str;
        last_signature = message.get_request_headers ().get_one (SIGNATURE_HEADER);
        var status = 200u;
        var reply = "{\"path\":\"%s\"}".printf (path);
        if (path == "/v1/refuse") {
            status = 403;
            reply = "{\"error\":\"not linked\"}";
        } else if (path == "/v1/broken") {
            status = 500;
            reply = "oops";
        } else if (path == "/v1/signed" || path == "/v1/forged") {
            try {
                var nonce = str (parse_object (body.str), "nonce");
                var key = path == "/v1/signed" ? keys : KeyPair.signing ();
                message.get_response_headers ().append (SIGNATURE_HEADER, sign (reply_to_sign (nonce, reply), key.secret_key));
            } catch (LinkError e) {
                assert_no_error (e);
            }
        }
        message.set_status (status, null);
        message.set_response ("application/json", Soup.MemoryUse.COPY, reply.data);
    }
}

delegate void Start (AsyncReadyCallback done);

AsyncResult finished (Start start) {
    var loop = new MainLoop ();
    AsyncResult? got = null;
    start ((object, result) => {
        got = result;
        loop.quit ();
    });
    loop.run ();
    return got;
}

void test_client_calls () {
    var other = new Other ();
    var client = new Client (other.port, { "slow" });
    try {
        var hello = client.get_hello.end (finished ((done) => client.get_hello.begin ("127.0.0.1", done)));
        assert_cmpstr (str (hello, "path"), CompareOperator.EQ, "/v1/hello");

        var keys = KeyPair.signing ();
        var reply = client.post.end (finished ((done) => client.post.begin ("127.0.0.1", "slow", "{\"a\":1}", keys.secret_key, done)));
        assert_cmpstr (str (reply, "path"), CompareOperator.EQ, "/v1/slow");
        assert_cmpstr (other.last_body, CompareOperator.EQ, "{\"a\":1}");
        assert_true (verify (other.last_body, other.last_signature, keys.public_key));

        client.deposit.end (finished ((done) => client.deposit.begin ("127.0.0.1", "{}", done)));
        assert_null (other.last_signature);

        var args = new Json.Object ();
        args.set_string_member ("what", "status");
        var signed = client.call_signed.end (finished ((done) => client.call_signed.begin (
            "link", keys.secret_key, other.keys.public_key, "127.0.0.1", "signed", args, done)));
        assert_cmpstr (str (signed, "path"), CompareOperator.EQ, "/v1/signed");
        var asked = parse_object (other.last_body);
        assert_cmpstr (str (asked, "method"), CompareOperator.EQ, "signed");
        assert_cmpstr (str (asked.get_object_member ("args"), "what"), CompareOperator.EQ, "status");
        assert_true (verify (other.last_body, other.last_signature, keys.public_key));
    } catch (Error e) {
        assert_no_error (e);
    }
    other.server.disconnect ();
}

// The message of the error that a call ends with
string failure_of (Client client, Other other, string method, out Error failure) {
    var keys = KeyPair.signing ();
    try {
        client.call_signed.end (finished ((done) => client.call_signed.begin (
            "link", keys.secret_key, other.keys.public_key, "127.0.0.1", method, null, done)));
        assert_not_reached ();
    } catch (Error e) {
        failure = e;
        return e.message;
    }
}

void test_client_refusals () {
    var other = new Other ();
    var client = new Client (other.port);
    Error failure;
    assert_cmpstr (failure_of (client, other, "refuse", out failure), CompareOperator.EQ, "That computer refused: not linked");
    assert_true (failure is LinkError.REFUSED);
    assert_cmpstr (failure_of (client, other, "broken", out failure), CompareOperator.EQ, "That computer refused: HTTP 500");
    // Unsigned, and signed by someone else
    foreach (unowned var method in new string[] { "plain", "forged" }) {
        assert_cmpstr (failure_of (client, other, method, out failure), CompareOperator.EQ,
                       "The reply did not come from the linked computer.");
        assert_true (failure is LinkError.REFUSED);
    }
    other.server.disconnect ();
    assert_true (failure_of (client, other, "signed", out failure).has_prefix ("Could not reach that computer: "));
    assert_true (failure is LinkError.UNREACHABLE);

    // An IPv6 address is bracketed in the URL: nothing listens there, so it is reached for and not found
    try {
        client.get_hello.end (finished ((done) => client.get_hello.begin ("::1", done)));
        assert_not_reached ();
    } catch (Error e) {
        assert_true (e is IOError.CONNECTION_REFUSED);
    }
}

void add (TestSuite suite, string name, TestFixtureFunc body) {
    suite.add (new TestCase (name, set_up, body, tear_down));
}

int main (string[] args) {
    Test.init (ref args);
    var suite = new TestSuite ("state");
    add (suite, "mailbox-keeps", test_mailbox_keeps);
    add (suite, "mailbox-limits", test_mailbox_limits);
    add (suite, "mailbox-bad-files", test_mailbox_bad_files);
    add (suite, "private-files", test_private_files);
    add (suite, "bad-input", test_bad_input);
    add (suite, "tailnet-status", test_tailnet_status);
    add (suite, "tailnet-whois", test_tailnet_whois);
    add (suite, "client-calls", test_client_calls);
    add (suite, "client-refusals", test_client_refusals);
    TestSuite.get_root ().add_suite ((owned) suite);
    return Test.run ();
}
