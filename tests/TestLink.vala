using OrbylisLink;

void test_signatures () {
    var keys = KeyPair.signing ();
    var other = KeyPair.signing ();
    var body = request_body ("link", "status", 1000, random_id ());
    try {
        var signature = sign (body, keys.secret_key);
        assert_true (verify (body, signature, keys.public_key));
        assert_false (verify (body + " ", signature, keys.public_key));
        assert_false (verify (body, signature, other.public_key));
        assert_false (verify (body, "", keys.public_key));
        assert_false (verify (body, signature, "not a key"));
    } catch (LinkError e) {
        assert_not_reached ();
    }
}

bool refused (ReplayGuard guard, string nonce, int64 time, int64 now) {
    try {
        guard.check ("link", nonce, time, now);
        return false;
    } catch (LinkError e) {
        return true;
    }
}

void test_replays () {
    var guard = new ReplayGuard ();
    var nonce = random_id ();
    assert_false (refused (guard, nonce, 1000, 1000));
    assert_true (refused (guard, nonce, 1000, 1001));
    assert_true (refused (guard, nonce, 1000, 1000 + MAX_CLOCK_SKEW));
    assert_true (refused (guard, random_id (), 1000, 1000 + MAX_CLOCK_SKEW + 1));
    assert_true (refused (guard, "short", 1000, 1000));
    assert_false (refused (guard, random_id (), 1000, 1000 + MAX_CLOCK_SKEW));
}

void test_envelopes () {
    var a = KeyPair.sealing ();
    var b = KeyPair.sealing ();
    var c = KeyPair.sealing ();
    try {
        var envelope = Envelope.seal ("hello", "node", "link", b.public_key, a.secret_key, 1000);
        assert_cmpstr (envelope.open (a.public_key, b.secret_key), CompareOperator.EQ, "hello");
        var read = Envelope.read (parse_object (envelope.to_text ()), 1000);
        assert_cmpstr (read.open (a.public_key, b.secret_key), CompareOperator.EQ, "hello");
        try {
            envelope.open (c.public_key, b.secret_key);
            assert_not_reached ();
        } catch (LinkError e) {
            assert_true (e is LinkError.REFUSED);
        }
        try {
            Envelope.read (parse_object (envelope.to_text ()), 1000 + MESSAGE_LIFETIME + 1);
            assert_not_reached ();
        } catch (LinkError e) {
        }
    } catch (LinkError e) {
        assert_not_reached ();
    }
}

void test_confirmation () {
    var one = confirmation_number ({ "a", "b" });
    assert_cmpuint (one.length, CompareOperator.EQ, 6);
    assert_cmpstr (one, CompareOperator.EQ, confirmation_number ({ "a", "b" }));
    assert_cmpstr (one, CompareOperator.NE, confirmation_number ({ "a", "c" }));
    // Splitting the text differently is a different input
    assert_cmpstr (confirmation_number ({ "ab", "c" }), CompareOperator.NE, confirmation_number ({ "a", "bc" }));
}

/* Two devices can report one hostname; what people are shown has to tell them apart */
void test_device_names () {
    try {
        var folder = DirUtils.make_tmp ("link-XXXXXX");
        var tool = Path.build_filename (folder, "tailscale");
        FileUtils.set_contents (tool, """#!/bin/sh
cat <<'END'
{"BackendState": "Running",
 "Self": {"ID": "n1", "HostName": "deck", "DNSName": "deck.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.1"]},
 "Peer": {"a": {"ID": "n2", "HostName": "deck", "DNSName": "deck-1.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.2"]},
          "b": {"ID": "n3", "HostName": "shed", "TailscaleIPs": ["100.64.0.3"]}}}
END
""");
        FileUtils.chmod (tool, 0755);
        var path = Environment.get_variable ("PATH");
        Environment.set_variable ("PATH", folder + ":" + path, true);
        var loop = new MainLoop ();
        new Tailnet ().status.begin ((obj, res) => {
            try {
                Peer self;
                string[] ips;
                string state;
                var peers = ((Tailnet) obj).status.end (res, out self, out ips, out state);
                assert_cmpstr (self.name, CompareOperator.EQ, "deck");
                assert_cmpstr (peers[0].name, CompareOperator.EQ, "deck-1");
                assert_cmpstr (peers[1].name, CompareOperator.EQ, "shed");
            } catch (GLib.Error e) {
                error ("%s", e.message);
            }
            loop.quit ();
        });
        loop.run ();
        Environment.set_variable ("PATH", path, true);
        FileUtils.remove (tool);
        DirUtils.remove (folder);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

/* Posts `size` bytes, saying the length or not, and gives the status */
uint post (string url, int size, bool chunked) {
    var session = new Soup.Session ();
    var message = new Soup.Message ("POST", url);
    var data = new uint8[size];
    Memory.set (data, 'a', size);
    if (chunked) {
        message.set_request_body ("text/plain", new MemoryInputStream.from_data ((owned) data), -1);
    } else {
        message.set_request_body_from_bytes ("text/plain", new Bytes.take ((owned) data));
    }
    var loop = new MainLoop ();
    session.send_and_read_async.begin (message, Priority.DEFAULT, null, (obj, res) => {
        try {
            session.send_and_read_async.end (res);
        } catch (GLib.Error e) {
            // A refused sender may find the connection closed on it while still sending
            debug ("%s", e.message);
        }
        loop.quit ();
    });
    loop.run ();
    return message.status_code;
}

void test_request_limit () {
    try {
        var server = new Soup.Server (null);
        int64 longest = 0;
        server.add_handler ("/v1", (source, message) => {
            longest = int64.max (longest, message.get_request_body ().length);
            message.set_status (200, null);
        });
        limit_requests (server, "/v1", 1000);
        server.listen_local (0, Soup.ServerListenOptions.IPV4_ONLY);
        var url = server.get_uris ().data.to_string () + "v1/x";

        assert_cmpuint (post (url, 1000, false), CompareOperator.EQ, 200);
        assert_cmpuint (post (url, 1000, true), CompareOperator.EQ, 200);
        assert_cmpuint (post (url, 4 * 1024 * 1024, false), CompareOperator.NE, 200);
        assert_cmpuint (post (url, 4 * 1024 * 1024, true), CompareOperator.NE, 200);
        assert_true (longest == 1000);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

int main (string[] args) {
    Test.init (ref args);
    Test.add_func ("/link/signatures", test_signatures);
    Test.add_func ("/link/replays", test_replays);
    Test.add_func ("/link/envelopes", test_envelopes);
    Test.add_func ("/link/confirmation", test_confirmation);
    Test.add_func ("/link/device-names", test_device_names);
    Test.add_func ("/link/request-limit", test_request_limit);
    return Test.run ();
}
