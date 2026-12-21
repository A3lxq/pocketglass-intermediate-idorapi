# Case File 3: IDOR API

"Offline mode" needed a token the app itself could issue when the
backend was briefly unreachable mid-approval, so engineering baked
the signing secret into the client. Nobody revisited that decision
once the backend came back online and started accepting those same
tokens as if they were legitimate -- or noticed the invoice endpoint
never checked whose invoice it was actually handing back.
