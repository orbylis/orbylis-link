/* Calls to another Orbylis computer on the tailnet. Always to an address tailscaled gave for that device. */
namespace OrbylisLink {
    public class Client : Object {
        public uint16 port { get; construct; }
        /* Methods the other computer takes a while to answer, such as starting a desktop */
        public string[] slow_methods { get; construct; }

        private Soup.Session session;
        private Soup.Session patient;

        public Client (uint16 port, string[] slow_methods = {}) {
            Object (port: port, slow_methods: slow_methods);
        }

        construct {
            session = new Soup.Session () { timeout = 30 };
            // Straight to the tailnet address, whatever proxy the system uses
            session.set_proxy_resolver (null);
            patient = new Soup.Session () { timeout = 120 };
            patient.set_proxy_resolver (null);
        }

        private static string host_of (string address) {
            return ":" in address ? "[%s]".printf (address) : address;
        }

        /* Whether the device at `address` runs the service (or a relay) */
        public async Json.Object get_hello (string address) throws GLib.Error {
            var message = new Soup.Message ("GET", "http://%s:%u/v1/hello".printf (host_of (address), port));
            var timeout = new Cancellable ();
            var source = Timeout.add_seconds (4, () => {
                timeout.cancel ();
                return Source.CONTINUE;
            });
            try {
                var reply = yield session.send_and_read_async (message, Priority.DEFAULT, timeout);
                var text = new StringBuilder ();
                text.append_len ((string) reply.get_data (), reply.length);
                return parse_object (text.str);
            } finally {
                Source.remove (source);
            }
        }

        public async Json.Object post (string address, string method, string body, string? secret_key) throws GLib.Error {
            string? signature;
            return parse_object (yield send (address, method, body, secret_key, null, out signature));
        }

        /* A message on its way: a computer that went to sleep a moment ago still counts as online, and whoever is
         * asking may shut down before a long wait is over. Give up quickly, so that others can hold it. */
        public async void deposit (string address, string body) throws GLib.Error {
            var timeout = new Cancellable ();
            var source = Timeout.add_seconds (6, () => {
                timeout.cancel ();
                return Source.CONTINUE;
            });
            try {
                string? signature;
                yield send (address, "deposit", body, null, timeout, out signature);
            } finally {
                Source.remove (source);
            }
        }

        protected async string send (string address, string method, string body, string? secret_key,
                                     Cancellable? cancellable, out string? reply_signature) throws GLib.Error {
            var message = new Soup.Message ("POST", "http://%s:%u/v1/%s".printf (host_of (address), port, method));
            message.set_request_body_from_bytes ("application/json", new Bytes (body.data));
            if (secret_key != null) {
                message.get_request_headers ().append (SIGNATURE_HEADER, sign (body, secret_key));
            }

            Bytes reply;
            try {
                var sender = method in slow_methods ? patient : session;
                reply = yield sender.send_and_read_async (message, Priority.DEFAULT, cancellable);
            } catch (GLib.Error e) {
                throw new LinkError.UNREACHABLE (GLib.dgettext (null, "Could not reach that computer: %s"), e.message);
            }
            var text = new StringBuilder ();
            text.append_len ((string) reply.get_data (), reply.length);
            if (message.status_code != 200) {
                string reason;
                try {
                    reason = str (parse_object (text.str), "error");
                } catch (LinkError e) {
                    reason = "HTTP %u".printf (message.status_code);
                }
                throw new LinkError.REFUSED (GLib.dgettext (null, "That computer refused: %s"), reason);
            }
            reply_signature = message.get_response_headers ().get_one (SIGNATURE_HEADER);
            return text.str;
        }

        /* A signed request on an existing link; the reply has to be signed by the other side of it */
        public async Json.Object call_signed (string link_id, string my_sign_secret, string peer_sign_key,
                                              string address, string method, Json.Object? args = null) throws GLib.Error {
            var nonce = random_id ();
            var body = request_body (link_id, method, new DateTime.now_utc ().to_unix (), nonce, args);
            string? signature;
            var reply = yield send (address, method, body, my_sign_secret, null, out signature);
            if (signature == null || !verify (reply_to_sign (nonce, reply), signature, peer_sign_key)) {
                throw new LinkError.REFUSED (GLib.dgettext (null, "The reply did not come from the linked computer."));
            }
            return parse_object (reply);
        }
    }
}
