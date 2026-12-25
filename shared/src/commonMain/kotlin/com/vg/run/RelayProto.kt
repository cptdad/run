package com.vg.run

/**
 * The relay protocol version a 3.0 app speaks (build spec 3.0, section 6): EVERY request to
 * the relay carries `X-Proto: 3`. Once the relay's gate is on it answers a request without
 * it 503, so a caller that forgot it (push registration, telemetry, the notice, the warm-up)
 * would fail silently. Defined ONCE here; added in exactly two kinds of place:
 *  - the platform transports themselves (PlatformHttpClient.android.kt's request builder and
 *    PlatformHttpClient.ios.kt's URL-session and bridge calls), which every relay request of
 *    the app goes through, so no caller can leave it out;
 *  - MessageManager's own transport delegate, so a test double sees it too.
 * `GET /`, `GET /notice` and `POST /bugreport` are exempt on the relay but carry it anyway:
 * the rule is simply "always". RelayProtoHeaderSourceTest keeps the census.
 * Public so Swift could read it from the framework; Swift builds no relay request of its own.
 */
object RelayProto {
    const val HEADER: String = "X-Proto"
    const val VALUE: String = "3"

    /** [headers] with `X-Proto: 3`; a caller's own value for the name (any case) is replaced, never duplicated. */
    fun withHeader(headers: Map<String, String>): Map<String, String> =
        headers.filterKeys { !it.equals(HEADER, ignoreCase = true) } + (HEADER to VALUE)
}
