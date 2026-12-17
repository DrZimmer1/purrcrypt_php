# Chat example

[Русский](CHAT.ru.md)

This is a PHP/C++/JNI interoperability lab, not a secure messenger. The server sees plaintext, temporarily stores room state, and exports a diagnostic log. Use synthetic messages only. Close the room after testing; restrict access to the page, then remove it.

1. Put `chat.php` next to `PurrCrypt.php` on an HTTPS host.
2. Run `python tools/chat_key.py` locally. Keep the random operator key private. Copy `chat.config.example.php` to `chat.config.php`, set the full HTTPS URL of `chat.php` and the generated `operator_hash`. Do not commit local configuration. The chat fails closed without configuration.
3. Get `purrcrypt-android-chat-demo.zip` from the C++ port Releases. Set the same exact HTTPS URL as `ENDPOINT` in `src/org/purrcrypt/chat/ChatActivity.java`, then build the app as instructed in the archive. Do not disable TLS trust or invitation URL checks.
4. Log in to the web page with the operator key, create an invitation and transfer it to Android. Compare both key fingerprints on both devices through a trusted channel and approve the room. Send messages in both directions.
5. Export the web log. R1 mobile log export may conflict with polling; export failure is not evidence of a crypto failure.

```text
PHP                    Android
  |--- invitation ----->|
  |<-- encrypted hello--|
  |--- challenge ------>|
  |<-- confirmation ----|
  |  verify fingerprints|
  |<--> encrypted chat -|
```

Pairing demonstrates key possession and is not intended as a full authentication protocol. Logs contain plaintext test messages; invitations contain a one-time secret. Do not publish them. No live endpoint or operator key is shipped.
