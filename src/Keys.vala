/* Small helpers for the root-only state files that hold keys. */
namespace OrbylisLink {
    public int64 unix_now () {
        return new DateTime.now_utc ().to_unix ();
    }

    /* Written whole and renamed, never readable by others */
    public void save_private (string path, string contents) throws GLib.Error {
        FileUtils.set_contents_full (path, contents, -1, FileSetContentsFlags.CONSISTENT, 0600);
    }

    /* The Tailscale address families an `authorized_keys` `from=` option has to allow */
    public const string TAILNET_SOURCES = "100.64.0.0/10,fd7a:115c:a1e0::/48";

    /* A six-digit number both people see, made from what both computers hold, so that someone else on the same
     * Tailscale login who is in the middle cannot show both sides the same number. */
    public string confirmation_number (string[] parts) {
        var text = new StringBuilder ();
        foreach (unowned var part in parts) {
            text.append (part.length.to_string ()).append (":").append (part).append ("\n");
        }
        var digest = Checksum.compute_for_string (ChecksumType.SHA256, text.str);
        // Eight hex digits are 32 bits: reduce into a million
        uint32 value = 0;
        for (var i = 0; i < 8; i++) {
            value = (value << 4) | (uint32) (digest[i] >= 'a' ? digest[i] - 'a' + 10 : digest[i] - '0');
        }
        return "%06u".printf (value % 1000000);
    }
}
