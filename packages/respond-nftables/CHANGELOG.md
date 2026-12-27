# Changelog

## 0.1.2

Three fixes. A MAC target was rendered as an IPv6 address and is now `ether saddr`. `block-destination` matched the source and now matches the destination. `rate-limit` had no verdict, so it limited nothing. It now drops traffic over the rate. A target that is not an address throws. Before, a host name produced text with a drop and no address match.

## 0.1.1

Family, table, and chain must be identifiers. A target cannot carry `#` or a quote. An IPv6 target is `ip6 saddr`. The function still only returns text.

## 0.1.0

Text-only nftables rules. Nothing is executed.
