# smbcapac-b2b-pinggw-config

PingGateway extension and route configuration for the SMBC APAC B2B banking API workstream.

## Scope

This repo contains the Java extension code (Maven) and route configs.

## What's in here

- `src/main/java/com/smbc/apac/b2b/gateway/` - Java extension
- `src/main/resources/routes/` - 3 route JSONs (token, introspect, jwks)
- `src/test/java/` - JUnit5 tests
- `pom.xml` - Maven build, PingGateway deps declared as `provided`

## Build

```
mvn clean package
```

Produces a shaded JAR with Nimbus JOSE+JWT bundled and relocated.


Feature branches off `develop`. PRs into `develop` require peer review.
