---
title: "OpenID Connect"
---

Traefik Forward Auth support generic OpenID Connect providers. This includes Auth0, Okta, etc.

To use an OpenID Connect provider for user authentication, create an application and configure the callback to `https://<endpoint>/portals/<portal>/oauth2/callback` (see [examples](/docs/configuration#exposing-traefik-forward-auth) depending on how Traefik Forward Auth is exposed).

Configure a provider with these options in the `openIDConnect` property:

- [`tokenIssuer`](/advanced/all-configuration-options#config-opt-portals.$.providers.$-openidconnect-portals-$-providers-$-openidconnect-tokenissuer): Token issuer  
   This is generally a URL like `https://tenant.identityprovider.com/`.  
   Traefik Forward Auth will try to fetch the OpenID Configuration document at `<tokenIssuer>/.well-known/openid-configuration`; in this example, `https://tenant.identityprovider.com/.well-known/openid-configuration`.
- [`clientID`](/advanced/all-configuration-options#config-opt-portals.$.providers.$-openidconnect-portals-$-providers-$-openidconnect-clientid): Client ID of your application
- [`clientSecret`](/advanced/all-configuration-options#config-opt-portals.$.providers.$-openidconnect-portals-$-providers-$-openidconnect-clientsecret): Client secret of your application

The OpenID Connect provider supports additional configuration options that can be helpful to configure how Traefik Forward Auth communicates with the Identity Provider:

- [`tlsInsecureSkipVerify`](/advanced/all-configuration-options#config-opt-portals.$.providers.$-openidconnect-portals-$-providers-$-openidconnect-tlsinsecureskipverify): If true, skips validating TLS certificates when communicating with the Identity Provider. While this option can enable support for self-signed TLS certificates, it should be used with caution.
- [`tlsCACertificatePEM`](/advanced/all-configuration-options#config-opt-portals.$.providers.$-openidconnect-portals-$-providers-$-openidconnect-tlscacertificatepem): PEM-encoded CA certificate used when communicating with the Identity Provider.
- [`tlsCACertificatepath`](/advanced/all-configuration-options#config-opt-portals.$.providers.$-openidconnect-portals-$-providers-$-openidconnect-tlscacertificatepath): Path to a file containing the PEM-encoded CA certificate used when communicating with the Identity Provider.

## Post-quantum signatures (ML-DSA)

Traefik Forward Auth accepts ML-DSA credentials from Identity Providers that offer them, alongside the algorithms they already use:

- **ID tokens:** ID tokens signed with `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` are verified using the `AKP` keys the Identity Provider publishes in its JWKS. The issuer, audience, and expiration checks are the same as for other algorithms. If the token includes an `at_hash` claim, it's validated using SHAKE256, as specified by the [OpenID Connect Token Hash Algorithms](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html) guide. During a key rollover, tokens signed with any key in the JWKS are accepted, so the Identity Provider can publish an ML-DSA key next to its existing one.
- **TLS certificates:** Traefik Forward Auth validates ML-DSA certificate chains when connecting to the Identity Provider. ML-DSA is only defined for TLS 1.3, so the Identity Provider must support it. If the chain doesn't lead to a CA in the system trust store, set `tlsCACertificatePEM` or `tlsCACertificatePath`.

## Full configuration example

The following is a complete `tfa-config.yaml` example using a generic OpenID Connect provider.

```yaml
# tfa-config.yaml
server:
  # Domain(s) served by Traefik Forward Auth
  # `domain` is the cookie domain (the domain where the app is reachable, or a parent domain)
  # `authHost` is the public hostname of Traefik Forward Auth itself (omit it when using "sub-path" mode)
  domains:
    - domain: "example.com"
      authHost: "auth.example.com"

portals:
  - name: "main"
    providers:
      # Configure authentication with OpenID Connect
      - openIDConnect:
          tokenIssuer: "https://tenant.identityprovider.com"
          clientID: "your-client-id"
          clientSecret: "your-client-secret"

          # Optional: TLS configuration for communicating with the Identity Provider
          #tlsInsecureSkipVerify: false
          #tlsCACertificatePEM: ""
          #tlsCACertificatePath: ""
```

[Full list of configuration options for OpenID Connect](/advanced/all-configuration-options#using-openid-connect)
