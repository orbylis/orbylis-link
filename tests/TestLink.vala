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

int main (string[] args) {
    Test.init (ref args);
    Test.add_func ("/link/signatures", test_signatures);
    Test.add_func ("/link/replays", test_replays);
    Test.add_func ("/link/envelopes", test_envelopes);
    Test.add_func ("/link/confirmation", test_confirmation);
    return Test.run ();
}
