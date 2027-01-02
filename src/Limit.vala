/* libsoup holds a whole request in memory before its handler runs, so a server refuses an outsized one while it
 * is still arriving. */
namespace OrbylisLink {
    private void refuse_request (Soup.ServerMessage message) {
        // What still arrives is thrown away, and the handler is not called once a status is set
        message.get_request_body ().set_accumulate (false);
        message.get_request_body ().truncate ();
        message.set_status (413, null);
        message.get_response_headers ().replace ("Connection", "close");
    }

    /* Requests under `path` with a body over `max` bytes are answered 413 and never kept */
    public void limit_requests (Soup.Server server, string path, int64 max) {
        server.add_early_handler (path, (source, message) => {
            if (message.get_request_headers ().get_content_length () > max) {
                refuse_request (message);
                return;
            }
            // A chunked request does not say how long it is
            int64 got = 0;
            message.got_chunk.connect ((chunk) => {
                got += chunk.get_size ();
                if (got > max) {
                    refuse_request (message);
                }
            });
        });
    }
}
