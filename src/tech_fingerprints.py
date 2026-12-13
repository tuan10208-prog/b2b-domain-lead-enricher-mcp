#!/usr/bin/env python3
"""100+ deterministic B2B Tech Stack fingerprints across HTTP headers, cookies, meta tags, scripts, and DNS."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import re

from .doh_client import DnsSignals


@dataclass(frozen=True)
class TechFingerprint:
    """Declarative fingerprint rule across HTTP/HTML/DNS signal surfaces."""

    name: str
    category: str
    headers: tuple[tuple[str, str], ...] = ()
    cookies: tuple[str, ...] = ()
    meta_generators: tuple[str, ...] = ()
    asset_patterns: tuple[str, ...] = ()
    html_markers: tuple[str, ...] = ()
    dns_txt_signals: tuple[str, ...] = ()
    spf_includes: tuple[str, ...] = ()
    email_providers: tuple[str, ...] = ()


TECH_FINGERPRINT_CATALOG: tuple[TechFingerprint, ...] = (
    # --- Cloud, CDN, Hosting & Reverse Proxies ---
    TechFingerprint(
        "Cloudflare",
        "cloud_cdn",
        headers=(("cf-ray", ""), ("server", "cloudflare")),
        cookies=("__cf_bm", "cf_clearance", "__cflb"),
        asset_patterns=("cdnjs.cloudflare.com", "challenges.cloudflare.com"),
    ),
    TechFingerprint(
        "Cloudflare Turnstile",
        "security",
        asset_patterns=("challenges.cloudflare.com/turnstile",),
        html_markers=("cf-turnstile",),
    ),
    TechFingerprint(
        "Cloudflare Web Analytics",
        "analytics",
        asset_patterns=("static.cloudflareinsights.com",),
    ),
    TechFingerprint(
        "Vercel",
        "cloud_cdn",
        headers=(("x-vercel-id", ""), ("x-vercel-cache", ""), ("server", "vercel")),
        dns_txt_signals=("vercel-domain-verification",),
    ),
    TechFingerprint(
        "Netlify",
        "cloud_cdn",
        headers=(("x-nf-request-id", ""), ("server", "netlify")),
        dns_txt_signals=("netlify-verification",),
    ),
    TechFingerprint(
        "Fly.io",
        "cloud_cdn",
        headers=(("fly-request-id", ""), ("server", "fly")),
    ),
    TechFingerprint(
        "Render",
        "cloud_cdn",
        headers=(("x-render-origin-server", ""),),
    ),
    TechFingerprint(
        "Heroku",
        "cloud_cdn",
        headers=(("via", "vegur"), ("x-heroku-", "")),
    ),
    TechFingerprint(
        "GitHub Pages",
        "cloud_cdn",
        headers=(("x-github-request-id", ""), ("server", "github.com")),
    ),
    TechFingerprint(
        "Fastly",
        "cloud_cdn",
        headers=(("fastly-debug-digest", ""), ("x-fastly-request-id", ""), ("x-served-by", "cache-")),
    ),
    TechFingerprint(
        "AWS CloudFront",
        "cloud_cdn",
        headers=(("x-amz-cf-id", ""), ("x-amz-cf-pop", ""), ("via", "cloudfront")),
        asset_patterns=(".cloudfront.net/",),
    ),
    TechFingerprint(
        "Amazon S3",
        "cloud_cdn",
        headers=(("server", "amazons3"), ("x-amz-request-id", "")),
        asset_patterns=(".s3.amazonaws.com", "s3.us-"),
    ),
    TechFingerprint(
        "Akamai",
        "cloud_cdn",
        headers=(("x-akamai-transformed", ""), ("server", "akamaighost")),
        asset_patterns=("akamaized.net",),
    ),
    TechFingerprint(
        "Bunny.net",
        "cloud_cdn",
        headers=(("server", "bunnycdn"), ("cdn-pullzone", "")),
        asset_patterns=(".b-cdn.net/",),
    ),
    TechFingerprint(
        "Google Cloud",
        "cloud_cdn",
        headers=(("via", "1.1 google"), ("server", "gfe")),
        asset_patterns=("storage.googleapis.com",),
    ),
    TechFingerprint(
        "Microsoft Azure",
        "cloud_cdn",
        headers=(("x-azure-ref", ""), ("x-ms-request-id", "")),
        asset_patterns=(".azureedge.net", ".blob.core.windows.net"),
    ),
    TechFingerprint(
        "Envoy",
        "cloud_cdn",
        headers=(("x-envoy-upstream-service-time", ""), ("server", "envoy")),
    ),
    TechFingerprint(
        "Nginx",
        "cloud_cdn",
        headers=(("server", "nginx"),),
    ),
    TechFingerprint(
        "Apache HTTP Server",
        "cloud_cdn",
        headers=(("server", "apache"),),
    ),
    TechFingerprint(
        "Caddy",
        "cloud_cdn",
        headers=(("server", "caddy"),),
    ),
    # --- Frontend & Fullstack Frameworks ---
    TechFingerprint(
        "Next.js",
        "frontend",
        headers=(("x-nextjs-cache", ""), ("x-powered-by", "next.js")),
        meta_generators=("next.js",),
        asset_patterns=("/_next/static/", "/_next/image"),
        html_markers=('id="__next"', "__NEXT_DATA__"),
    ),
    TechFingerprint(
        "Nuxt.js",
        "frontend",
        meta_generators=("nuxt",),
        asset_patterns=("/_nuxt/",),
        html_markers=("__NUXT__", 'id="__nuxt"'),
    ),
    TechFingerprint(
        "Astro",
        "frontend",
        meta_generators=("astro",),
        asset_patterns=("/_astro/",),
        html_markers=("astro-island",),
    ),
    TechFingerprint(
        "Gatsby",
        "frontend",
        meta_generators=("gatsby",),
        html_markers=('id="___gatsby"',),
    ),
    TechFingerprint(
        "Remix",
        "frontend",
        html_markers=("__remixContext",),
    ),
    TechFingerprint(
        "SvelteKit",
        "frontend",
        asset_patterns=("/_app/immutable/",),
        html_markers=("data-sveltekit",),
    ),
    TechFingerprint(
        "React",
        "frontend",
        asset_patterns=("react.production.min.js", "react-dom.production.min.js", "unpkg.com/react"),
        html_markers=("data-reactroot", "data-reactid"),
    ),
    TechFingerprint(
        "Vue.js",
        "frontend",
        asset_patterns=("vue.global.prod.js", "vue.min.js", "unpkg.com/vue"),
        html_markers=("data-v-app",),
    ),
    TechFingerprint(
        "Angular",
        "frontend",
        meta_generators=("angular",),
        html_markers=("ng-version=",),
    ),
    TechFingerprint(
        "Alpine.js",
        "frontend",
        asset_patterns=("alpinejs",),
        html_markers=("x-data=",),
    ),
    TechFingerprint(
        "htmx",
        "frontend",
        asset_patterns=("htmx.org", "htmx.min.js"),
        html_markers=("hx-get=", "hx-post="),
    ),
    TechFingerprint(
        "jQuery",
        "frontend",
        asset_patterns=("jquery.min.js", "jquery-3.", "code.jquery.com"),
    ),
    TechFingerprint(
        "Tailwind CSS",
        "frontend",
        asset_patterns=("cdn.tailwindcss.com", "tailwind.min.css"),
    ),
    TechFingerprint(
        "Bootstrap",
        "frontend",
        asset_patterns=("bootstrap.min.css", "bootstrap.bundle.min.js", "cdn.jsdelivr.net/npm/bootstrap"),
    ),
    TechFingerprint(
        "Three.js",
        "frontend",
        asset_patterns=("three.min.js", "three.module.js"),
    ),
    # --- CMS, Site Builders & Docs Platforms ---
    TechFingerprint(
        "Webflow",
        "cms",
        meta_generators=("webflow",),
        asset_patterns=("website-files.com", "webflow.js"),
        html_markers=("data-wf-site", "data-wf-domain"),
    ),
    TechFingerprint(
        "Framer",
        "cms",
        meta_generators=("framer",),
        asset_patterns=("framerusercontent.com", "events.framer.com"),
        html_markers=("framer-badge", "data-framer-hydrate"),
    ),
    TechFingerprint(
        "WordPress",
        "cms",
        headers=(("x-pingback", "xmlrpc.php"), ("link", "wp-json")),
        cookies=("wp-settings-", "wordpress_logged_in"),
        meta_generators=("wordpress",),
        asset_patterns=("/wp-content/", "/wp-includes/"),
    ),
    TechFingerprint(
        "Elementor",
        "cms",
        meta_generators=("elementor",),
        asset_patterns=("/wp-content/plugins/elementor/",),
    ),
    TechFingerprint(
        "Ghost",
        "cms",
        headers=(("x-ghost-cache-status", ""),),
        meta_generators=("ghost",),
        asset_patterns=("/ghost/api/", "ghost.org/sdk"),
    ),
    TechFingerprint(
        "Drupal",
        "cms",
        headers=(("x-drupal-cache", ""), ("x-generator", "drupal")),
        meta_generators=("drupal",),
        asset_patterns=("/sites/default/files/", "drupal.js"),
    ),
    TechFingerprint(
        "HubSpot CMS",
        "cms",
        headers=(("x-hubspot-correlation-id", ""),),
        meta_generators=("hubspot",),
        asset_patterns=("hs-sites.com", "hubspotusercontent"),
    ),
    TechFingerprint(
        "Squarespace",
        "cms",
        meta_generators=("squarespace",),
        asset_patterns=("static1.squarespace.com", "squarespace-cdn.com"),
    ),
    TechFingerprint(
        "Wix",
        "cms",
        headers=(("x-wix-request-id", ""),),
        meta_generators=("wix.com",),
        asset_patterns=("static.wixstatic.com", "parastorage.com"),
    ),
    TechFingerprint(
        "Hugo",
        "cms",
        meta_generators=("hugo",),
    ),
    TechFingerprint(
        "Jekyll",
        "cms",
        meta_generators=("jekyll",),
    ),
    TechFingerprint(
        "Docusaurus",
        "cms",
        meta_generators=("docusaurus",),
    ),
    TechFingerprint(
        "Mintlify",
        "cms",
        asset_patterns=("mintlify.com",),
        html_markers=("mintlify",),
    ),
    TechFingerprint(
        "GitBook",
        "cms",
        meta_generators=("gitbook",),
        asset_patterns=("gitbook.io", "gitbook-x-"),
    ),
    TechFingerprint(
        "ReadMe",
        "cms",
        asset_patterns=("readme.io", "files.readme.io"),
    ),
    TechFingerprint(
        "Sanity",
        "cms",
        asset_patterns=("cdn.sanity.io",),
    ),
    TechFingerprint(
        "Contentful",
        "cms",
        asset_patterns=("images.ctfassets.net", "cdn.contentful.com"),
    ),
    TechFingerprint(
        "Prismic",
        "cms",
        asset_patterns=("images.prismic.io", "static.cdn.prismic.io"),
    ),
    TechFingerprint(
        "Storyblok",
        "cms",
        asset_patterns=("a.storyblok.com",),
    ),
    # --- Ecommerce ---
    TechFingerprint(
        "Shopify",
        "ecommerce",
        headers=(("x-shopify-stage", ""), ("x-shopid", "")),
        cookies=("_shopify_s", "_shopify_y", "shopify_pay_redirect"),
        asset_patterns=("cdn.shopify.com", "shopifycloud.com"),
        html_markers=("Shopify.theme", "shopify-section"),
    ),
    TechFingerprint(
        "WooCommerce",
        "ecommerce",
        cookies=("woocommerce_cart_hash", "woocommerce_items_in_cart"),
        meta_generators=("woocommerce",),
        asset_patterns=("/wp-content/plugins/woocommerce/",),
    ),
    TechFingerprint(
        "BigCommerce",
        "ecommerce",
        headers=(("x-bc-", ""),),
        asset_patterns=("cdn11.bigcommerce.com", "bigcommerce.com/s-"),
    ),
    TechFingerprint(
        "Magento",
        "ecommerce",
        headers=(("x-magento-cache-debug", ""),),
        cookies=("mage-cache-sessid",),
        asset_patterns=("/static/version", "mage/cookies"),
    ),
    TechFingerprint(
        "PrestaShop",
        "ecommerce",
        meta_generators=("prestashop",),
        cookies=("PrestaShop-",),
    ),
    # --- Payments & Billing ---
    TechFingerprint(
        "Stripe",
        "payments",
        cookies=("__stripe_mid", "__stripe_sid"),
        asset_patterns=("js.stripe.com", "checkout.stripe.com"),
        dns_txt_signals=("stripe-verification",),
    ),
    TechFingerprint(
        "Paddle",
        "payments",
        asset_patterns=("cdn.paddle.com",),
    ),
    TechFingerprint(
        "Lemon Squeezy",
        "payments",
        asset_patterns=("assets.lemonsqueezy.com", "app.lemonsqueezy.com"),
    ),
    TechFingerprint(
        "Chargebee",
        "payments",
        asset_patterns=("js.chargebee.com",),
    ),
    TechFingerprint(
        "Recurly",
        "payments",
        asset_patterns=("js.recurly.com",),
    ),
    TechFingerprint(
        "PayPal",
        "payments",
        asset_patterns=("www.paypal.com/sdk/js", "paypalobjects.com"),
    ),
    TechFingerprint(
        "Braintree",
        "payments",
        asset_patterns=("js.braintreegateway.com",),
    ),
    TechFingerprint(
        "Adyen",
        "payments",
        asset_patterns=("checkoutshopper-live.adyen.com",),
    ),
    # --- Auth & Security ---
    TechFingerprint(
        "Clerk",
        "auth",
        asset_patterns=("js.clerk.com", "clerk.accounts.dev"),
    ),
    TechFingerprint(
        "Auth0",
        "auth",
        asset_patterns=("cdn.auth0.com",),
    ),
    TechFingerprint(
        "Supabase",
        "auth_backend",
        asset_patterns=(".supabase.co", "@supabase/supabase-js"),
    ),
    TechFingerprint(
        "Firebase",
        "auth_backend",
        asset_patterns=("gstatic.com/firebasejs", "firebaseapp.com"),
    ),
    TechFingerprint(
        "reCAPTCHA",
        "security",
        asset_patterns=("google.com/recaptcha", "gstatic.com/recaptcha"),
    ),
    TechFingerprint(
        "hCaptcha",
        "security",
        asset_patterns=("js.hcaptcha.com", "hcaptcha.com/1/api.js"),
    ),
    TechFingerprint(
        "Cookiebot",
        "privacy",
        asset_patterns=("consent.cookiebot.com",),
    ),
    TechFingerprint(
        "OneTrust",
        "privacy",
        cookies=("OptanonConsent",),
        asset_patterns=("cdn.cookielaw.org", "onetrust.com"),
    ),
    # --- Analytics, Product Telemetry & Experimentation ---
    TechFingerprint(
        "Google Tag Manager",
        "analytics",
        asset_patterns=("googletagmanager.com/gtm.js",),
    ),
    TechFingerprint(
        "Google Analytics",
        "analytics",
        cookies=("_ga", "_gid"),
        asset_patterns=("google-analytics.com", "googletagmanager.com/gtag/js"),
    ),
    TechFingerprint(
        "PostHog",
        "analytics",
        cookies=("ph_phc_",),
        asset_patterns=("app.posthog.com", "us.i.posthog.com", "eu.i.posthog.com", "posthog-js"),
    ),
    TechFingerprint(
        "Segment",
        "analytics",
        cookies=("ajs_anonymous_id", "ajs_user_id"),
        asset_patterns=("cdn.segment.com/analytics.js",),
    ),
    TechFingerprint(
        "Mixpanel",
        "analytics",
        cookies=("mp_",),
        asset_patterns=("cdn.mxpnl.com",),
    ),
    TechFingerprint(
        "Amplitude",
        "analytics",
        cookies=("AMP_", "amplitude_id"),
        asset_patterns=("cdn.amplitude.com",),
    ),
    TechFingerprint(
        "Plausible Analytics",
        "analytics",
        asset_patterns=("plausible.io/js/",),
    ),
    TechFingerprint(
        "Fathom Analytics",
        "analytics",
        asset_patterns=("cdn.usefathom.com",),
    ),
    TechFingerprint(
        "Heap",
        "analytics",
        asset_patterns=("cdn.heapanalytics.com", "heapanalytics.com/js"),
    ),
    TechFingerprint(
        "FullStory",
        "analytics",
        cookies=("fs_uid",),
        asset_patterns=("edge.fullstory.com", "fullstory.com/s/fs.js"),
    ),
    TechFingerprint(
        "Hotjar",
        "analytics",
        cookies=("_hjSession", "_hjFirstSeen"),
        asset_patterns=("static.hotjar.com",),
    ),
    TechFingerprint(
        "Microsoft Clarity",
        "analytics",
        cookies=("_clck", "_clsk"),
        asset_patterns=("www.clarity.ms/tag/",),
    ),
    TechFingerprint(
        "LaunchDarkly",
        "experimentation",
        asset_patterns=("cdn.launchdarkly.com", "app.launchdarkly.com"),
    ),
    TechFingerprint(
        "Statsig",
        "experimentation",
        asset_patterns=("cdn.jsdelivr.net/npm/statsig-js", "statsigapi.net"),
    ),
    TechFingerprint(
        "Optimizely",
        "experimentation",
        asset_patterns=("cdn.optimizely.com",),
    ),
    TechFingerprint(
        "VWO",
        "experimentation",
        asset_patterns=("dev.visualwebsiteoptimizer.com",),
    ),
    TechFingerprint(
        "Meta Pixel",
        "ads_marketing",
        cookies=("_fbp",),
        asset_patterns=("connect.facebook.net/en_US/fbevents.js", "connect.facebook.net/signals"),
    ),
    TechFingerprint(
        "LinkedIn Insight Tag",
        "ads_marketing",
        asset_patterns=("snap.licdn.com/li.lms-analytics",),
    ),
    TechFingerprint(
        "TikTok Pixel",
        "ads_marketing",
        asset_patterns=("analytics.tiktok.com",),
    ),
    TechFingerprint(
        "X Pixel",
        "ads_marketing",
        asset_patterns=("static.ads-twitter.com",),
    ),
    TechFingerprint(
        "Microsoft Advertising",
        "ads_marketing",
        cookies=("_uetvid", "_uetsid"),
        asset_patterns=("bat.bing.com",),
    ),
    # --- CRM, Marketing Automation, Support & Lead Capture ---
    TechFingerprint(
        "HubSpot",
        "crm_marketing",
        cookies=("hubspotutk", "__hstc"),
        asset_patterns=("js.hs-scripts.com", "js.hsforms.net", "js.hs-analytics.net"),
        dns_txt_signals=("hubspot-developer-verification",),
        spf_includes=("hubspotemail.net",),
    ),
    TechFingerprint(
        "Salesforce",
        "crm_marketing",
        asset_patterns=("force.com/embeddedservice", "salesforce.com"),
        spf_includes=("_spf.salesforce.com",),
    ),
    TechFingerprint(
        "Salesforce Pardot",
        "crm_marketing",
        asset_patterns=("pi.pardot.com",),
    ),
    TechFingerprint(
        "Marketo",
        "crm_marketing",
        asset_patterns=("munchkin.marketo.net",),
    ),
    TechFingerprint(
        "Klaviyo",
        "crm_marketing",
        cookies=("__kla_id",),
        asset_patterns=("static.klaviyo.com",),
        dns_txt_signals=("klaviyo-site-verification",),
        spf_includes=("klaviyomail.com",),
    ),
    TechFingerprint(
        "Mailchimp",
        "crm_marketing",
        asset_patterns=("chimpstatic.com", "list-manage.com"),
        spf_includes=("servers.mcsv.net",),
    ),
    TechFingerprint(
        "Customer.io",
        "crm_marketing",
        asset_patterns=("assets.customer.io",),
        spf_includes=("customeriomail.com",),
    ),
    TechFingerprint(
        "Braze",
        "crm_marketing",
        asset_patterns=("js.appboycdn.com", "sdk.iad-01.braze.com"),
    ),
    TechFingerprint(
        "Clearbit",
        "crm_marketing",
        asset_patterns=("reveal.clearbit.com", "tag.clearbitscripts.com"),
    ),
    TechFingerprint(
        "6sense",
        "crm_marketing",
        asset_patterns=("j.6sc.co",),
    ),
    TechFingerprint(
        "Intercom",
        "support",
        cookies=("intercom-id-", "intercom-session-"),
        asset_patterns=("widget.intercom.io", "js.intercomcdn.com"),
        spf_includes=("intercom.io",),
    ),
    TechFingerprint(
        "Zendesk",
        "support",
        asset_patterns=("static.zdassets.com", "ekr.zdassets.com"),
        spf_includes=("mail.zendesk.com",),
    ),
    TechFingerprint(
        "Drift",
        "support",
        cookies=("drift_aid", "driftt_aid"),
        asset_patterns=("js.driftt.com",),
    ),
    TechFingerprint(
        "Crisp",
        "support",
        asset_patterns=("client.crisp.chat",),
    ),
    TechFingerprint(
        "Help Scout",
        "support",
        asset_patterns=("beacon-v2.helpscout.net",),
        spf_includes=("helpscout.net",),
    ),
    TechFingerprint(
        "Front",
        "support",
        asset_patterns=("chat-assets.frontapp.com",),
    ),
    TechFingerprint(
        "Freshdesk",
        "support",
        asset_patterns=("widget.freshworks.com", "freshdesk.com"),
    ),
    TechFingerprint(
        "Tawk.to",
        "support",
        asset_patterns=("embed.tawk.to",),
    ),
    TechFingerprint(
        "Calendly",
        "scheduling",
        asset_patterns=("assets.calendly.com", "calendly.com/assets"),
    ),
    TechFingerprint(
        "Cal.com",
        "scheduling",
        asset_patterns=("app.cal.com/embed", "cal.com/embed"),
    ),
    TechFingerprint(
        "Typeform",
        "forms",
        asset_patterns=("embed.typeform.com",),
    ),
    TechFingerprint(
        "Tally",
        "forms",
        asset_patterns=("tally.so/widgets/embed.js",),
    ),
    # --- Observability, Search, Video ---
    TechFingerprint(
        "Sentry",
        "observability",
        asset_patterns=("browser.sentry-cdn.com", "js.sentry-cdn.com"),
    ),
    TechFingerprint(
        "Datadog",
        "observability",
        asset_patterns=("datadoghq-browser-agent.com",),
    ),
    TechFingerprint(
        "Algolia",
        "search",
        asset_patterns=("cdn.jsdelivr.net/npm/algoliasearch", ".algolianet.com", "algolia.net"),
    ),
    TechFingerprint(
        "Mux",
        "media",
        asset_patterns=("stream.mux.com", "cdn.jsdelivr.net/npm/@mux/"),
    ),
    TechFingerprint(
        "Vimeo",
        "media",
        asset_patterns=("player.vimeo.com",),
    ),
    TechFingerprint(
        "Wistia",
        "media",
        asset_patterns=("fast.wistia.com", "fast.wistia.net"),
    ),
    TechFingerprint(
        "Loom",
        "media",
        asset_patterns=("cdn.loom.com", "www.loom.com/embed"),
    ),
    # --- Email Infra, Collaboration & Enterprise DNS Signals ---
    TechFingerprint(
        "Google Workspace",
        "email_infra",
        email_providers=("google_workspace",),
        spf_includes=("_spf.google.com",),
    ),
    TechFingerprint(
        "Microsoft 365",
        "email_infra",
        email_providers=("microsoft_365",),
        dns_txt_signals=("microsoft-domain-verification",),
        spf_includes=("spf.protection.outlook.com",),
    ),
    TechFingerprint(
        "Proton Mail",
        "email_infra",
        email_providers=("protonmail",),
        spf_includes=("_spf.protonmail.ch",),
    ),
    TechFingerprint(
        "Fastmail",
        "email_infra",
        email_providers=("fastmail",),
        spf_includes=("spf.messagingengine.com",),
    ),
    TechFingerprint(
        "Zoho Mail",
        "email_infra",
        email_providers=("zoho",),
        dns_txt_signals=("zoho-verification",),
        spf_includes=("zoho.com",),
    ),
    TechFingerprint(
        "Amazon SES",
        "email_infra",
        email_providers=("aws_ses",),
        spf_includes=("amazonses.com",),
    ),
    TechFingerprint(
        "Cloudflare Email Routing",
        "email_infra",
        email_providers=("cloudflare_email",),
    ),
    TechFingerprint(
        "SendGrid",
        "email_infra",
        spf_includes=("sendgrid.net",),
    ),
    TechFingerprint(
        "Mailgun",
        "email_infra",
        spf_includes=("mailgun.org",),
    ),
    TechFingerprint(
        "Postmark",
        "email_infra",
        spf_includes=("spf.mtasv.net",),
    ),
    TechFingerprint(
        "Slack",
        "collaboration",
        dns_txt_signals=("slack-domain-verification",),
    ),
    TechFingerprint(
        "Atlassian",
        "collaboration",
        asset_patterns=("statuspage.io",),
        dns_txt_signals=("atlassian-domain-verification",),
    ),
    TechFingerprint(
        "Notion",
        "collaboration",
        dns_txt_signals=("notion-domain-verification",),
    ),
    TechFingerprint(
        "Figma",
        "collaboration",
        dns_txt_signals=("figma-domain-verification",),
    ),
    TechFingerprint(
        "Miro",
        "collaboration",
        dns_txt_signals=("miro-verification",),
    ),
    TechFingerprint(
        "Linear",
        "collaboration",
        dns_txt_signals=("linear-domain-verification",),
    ),
    TechFingerprint(
        "DocuSign",
        "collaboration",
        dns_txt_signals=("docusign-verification",),
    ),
    TechFingerprint(
        "Zoom",
        "collaboration",
        dns_txt_signals=("zoom-domain-verification",),
    ),
    TechFingerprint(
        "1Password",
        "security",
        dns_txt_signals=("1password-domain-verification",),
    ),
    TechFingerprint(
        "OpenAI",
        "ai_platform",
        dns_txt_signals=("openai-domain-verification",),
    ),
    TechFingerprint(
        "Anthropic",
        "ai_platform",
        dns_txt_signals=("anthropic-domain-verification",),
    ),
    TechFingerprint(
        "Backend Frameworks (.NET)",
        "backend",
        headers=(("x-powered-by", "asp.net"), ("x-aspnet-version", "")),
    ),
    TechFingerprint(
        "PHP",
        "backend",
        headers=(("x-powered-by", "php"),),
        cookies=("PHPSESSID",),
    ),
    TechFingerprint(
        "Express.js",
        "backend",
        headers=(("x-powered-by", "express"),),
    ),
    TechFingerprint(
        "Ruby on Rails",
        "backend",
        headers=(("x-powered-by", "phusion passenger"),),
        html_markers=('name="csrf-param" content="authenticity_token"',),
    ),
    TechFingerprint(
        "Django",
        "backend",
        cookies=("csrftoken",),
        html_markers=('name="csrfmiddlewaretoken"',),
    ),
)


def _extract_cookie_names(set_cookies: Iterable[str]) -> set[str]:
    names: set[str] = set()
    for header_val in set_cookies:
        if not header_val:
            continue
        # Handle comma-joined or individual Set-Cookie strings cleanly
        for part in re.split(r"(?:^|,\s*)(?=[A-Za-z0-9_!#$%&'*+.^`|~-]+=)", header_val):
            seg = part.strip()
            if "=" in seg:
                cname = seg.split("=", 1)[0].strip().lower()
                if cname:
                    names.add(cname)
    return names


def detect_tech_stack(
    *,
    headers_list: Iterable[Mapping[str, str]] = (),
    set_cookies: Iterable[str] = (),
    meta_generators: Iterable[str] = (),
    asset_urls: Iterable[str] = (),
    html_bodies: Iterable[str] = (),
    dns_signals: DnsSignals | None = None,
    ats_provider: str | None = None,
) -> list[str]:
    """Detect canonical B2B technologies across HTTP headers, cookies, HTML/scripts, and DNS."""
    merged_headers: list[tuple[str, str]] = []
    for hdrs in headers_list:
        for k, v in hdrs.items():
            merged_headers.append((k.lower(), v.lower()))

    cookie_names = _extract_cookie_names(set_cookies)
    gen_blob = " ".join(g.lower() for g in meta_generators if g)
    asset_blob = "\n".join(u.lower() for u in asset_urls if u)
    html_blob = "\n".join(html_bodies)
    html_blob_lower = html_blob.lower()

    txt_sigs = set(dns_signals.dnsTxtTechSignals) if dns_signals else set()
    spf_lower = (dns_signals.spfRecord or "").lower() if dns_signals else ""
    email_prov = (dns_signals.emailProvider or "none").lower() if dns_signals else "none"

    detected: dict[str, None] = {}

    for fp in TECH_FINGERPRINT_CATALOG:
        matched = False

        if fp.headers:
            for hk, hsub in fp.headers:
                for actual_k, actual_v in merged_headers:
                    if actual_k == hk or (hk.endswith("-") and actual_k.startswith(hk)):
                        if not hsub or hsub in actual_v:
                            matched = True
                            break
                if matched:
                    break

        if not matched and fp.cookies:
            for ck in fp.cookies:
                ck_low = ck.lower()
                if any(cn == ck_low or cn.startswith(ck_low) for cn in cookie_names):
                    matched = True
                    break

        if not matched and fp.meta_generators and gen_blob:
            if any(mg in gen_blob for mg in fp.meta_generators):
                matched = True

        if not matched and fp.asset_patterns and asset_blob:
            if any(pat.lower() in asset_blob for pat in fp.asset_patterns):
                matched = True

        if not matched and fp.html_markers and html_blob_lower:
            if any(marker.lower() in html_blob_lower for marker in fp.html_markers):
                matched = True

        if not matched and fp.dns_txt_signals and txt_sigs:
            if any(sig in txt_sigs for sig in fp.dns_txt_signals):
                matched = True

        if not matched and fp.spf_includes and spf_lower:
            if any(inc in spf_lower for inc in fp.spf_includes):
                matched = True

        if not matched and fp.email_providers and email_prov != "none":
            if email_prov in fp.email_providers:
                matched = True

        if matched:
            detected.setdefault(fp.name, None)

    if ats_provider:
        ats_display = {
            "greenhouse": "Greenhouse ATS",
            "lever": "Lever ATS",
            "ashby": "Ashby ATS",
            "workday": "Workday Recruiting",
            "workable": "Workable ATS",
            "smartrecruiters": "SmartRecruiters ATS",
        }.get(ats_provider.lower())
        if ats_display:
            detected.setdefault(ats_display, None)

    return list(detected.keys())
