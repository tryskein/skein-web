namespace SkeinWeb.Auth;

/// <summary>
/// Strongly-typed configuration for the BFF -> skein-api channel.
/// Populated from environment variables in Program.cs (no fallbacks).
/// </summary>
public sealed class SkeinApiOptions
{
    /// <summary>
    /// Base URL of the upstream skein-api, e.g. <c>http://skein-api:5100</c>.
    /// Used as <see cref="System.Net.Http.HttpClient.BaseAddress"/> for the
    /// typed SkeinApiClient and the reverse-proxy named client.
    /// </summary>
    public string Url { get; set; } = "";

    /// <summary>
    /// Shared secret on the X-Skein-Internal-Secret header. Must match the
    /// SKEIN_INTERNAL_SECRET configured on the skein-api side.
    /// </summary>
    public string InternalSecret { get; set; } = "";

    /// <summary>
    /// Whether a trusted proxy chain is configured (sk-163 S9), i.e.
    /// <c>SKEIN_TRUSTED_PROXIES</c> is non-empty. Gates the per-IP login
    /// throttle and the <c>X-Skein-Client-Ip</c> forward: BOTH are meaningful
    /// only when <c>Connection.RemoteIpAddress</c> reflects the real client,
    /// which requires at least one trusted proxy to honour X-Forwarded-For.
    ///
    /// When FALSE (the default, behind an ingress with no trusted-proxy config)
    /// RemoteIpAddress is the constant ingress/peer IP for EVERY user, so a
    /// per-IP bucket keyed on it would lump all logins into one bucket — an
    /// attacker could lock out the whole org with ~30 garbage POSTs/min. We
    /// therefore DISABLE the per-IP bucket (and skip the IP forward) in that
    /// state; the per-email throttle and the API in-memory backstop still run.
    /// Set automatically in Program.cs from SKEIN_TRUSTED_PROXIES; never an env
    /// var of its own.
    /// </summary>
    public bool ClientIpTrusted { get; set; }
}
