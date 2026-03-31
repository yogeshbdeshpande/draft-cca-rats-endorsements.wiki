# Mapping ARM CCA To CoRIM ECT

**Work in progress** Some refactoring needed before creating a PR.

NOTE: If we want to track the appraisal of each component individually we need to create one ECT per sw-component entry.

## CCA Platform Software Components

In the pseudocode, `arm-platform-X` is the shorthand for `arm-platform-X-label`.


```
func map-cca-platform-sw-components(
    P : arm-platform-claims,
    cpak : $crypto-key-type-choice,
) -> []ECT {
    ects : []ECT

    foreach sw-component in P.arm-platform-sw-components {
        ect := ECT::new()  # allocate new ECT

        # set authority, profile, and cm-type
        ect.authority[0] = cpak
        ect.profile = P.eat_profile
        ect.cmtype = evidence

        # set environment to impl-id
        ect.environment.class.class-id := tagged-bytes::new(P.arm-platform-implementation-id)

        # 1-element element-list from sw-component
        ect.element-list[0] = element-from-cca-sw-component(sw-component)

        ects = APPEND(ects, ect)
    }

    return ects
}

func element-from-cca-sw-component(
    C: arm-platform-sw-component,
) -> element-map {
    # create new element
    em := element-map::new()

    # set element-id to "cca.software-component"
    em.element-id = tstr::new("cca.software-component")

    # map CCA token SW component to ECT's element
    em.element-claims.name = C.measurement-type
    em.element-claims.version.version = C.version
    em.element-claims.digests[0].alg = C.measurement-desc
    em.element-claims.digests[0].val = C.measurement-value
    em.element-claims.cryptokeys[0] = tagged-bytes::NEW(C.signer-id)

    return em
}
```

# CCA Platform Configuration

```
func map-cca-platform-config(
    P : arm-platform-claims,
    cpak : $crypto-key-type-choice,
) -> ECT {
    ect := ECT::new()  # allocate new ECT

    # set authority, profile, and cm-type
    ect.authority[0] = cpak
    ect.profile = P.eat_profile
    ect.cmtype = evidence

    # set environment to impl-id
    ect.environment.class.class-id := tagged-bytes::new(P.arm-platform-implementation-id)

    ect.element-list[0] = element-from-cca-platform-config(P.arm-platform-config)

    return ect
}

func element-from-cca-platform-config(
    C : arm-platform-config,
) -> element-map {
    em := element-map::new()

    # set element-id to "cca.platform-config"
    em.element-id = tstr::new("cca.platform-config")

    # map CCA token platform config to ECT's element
    em.element-claims.raw-value = tagged-bytes::new(C)

    return em
}
```

# CCA Realm

```
func map-cca-realm(
    R : cca-realm-claims,
) -> []ECT {
    ects : []ECT

    # map REMs
    foreach i, rem in R.cca-realm-extensible-measurements {
        ect := ECT::new()  # allocate new ECT

        # set authority, profile, and cm-type
        ect.authority[0] = tagged-cose-key-type::new(R.cca-realm-public-key)
        ect.profile = R.eat_profile
        ect.cmtype = evidence

        # set environment to RIM
        ect.environment.class.class-id := tagged-bytes::new(R.cca-realm-initial-measurement)

        # synthesize element from REM
        em := element-map::new()
        em.element-id = tstr::new("cca.rem" + i)
        em.element-claims.digests[0].alg = R.cca-realm-hash-algo-id
        em.element-claims.digests[0].val = rem

        ect.element-list[0] = em

        ects = APPEND(ects, ect)
    }

    # map RIM
    ect := ECT::new()  # allocate new ECT

    # set authority, profile, and cm-type
    ect.authority[0] = tagged-cose-key-type::new(R.cca-realm-public-key)
    ect.profile = R.eat_profile
    ect.cmtype = evidence

    # set environment to RIM
    ect.environment.class.class-id := tagged-bytes::new(R.cca-realm-initial-measurement)

    # synthesize element from RIM
    em := element-map::new()
    em.element-id = tstr::new("cca.rim")
    em.element-claims.digests[0].alg = R.cca-realm-hash-algo-id
    em.element-claims.digests[0].val = R.cca-realm-initial-measurement

    ect.element-list[0] = em

    ects = APPEND(ects, ect)

    # map RPV
    ect := ECT::new()  # allocate new ECT

    # set authority, profile, and cm-type
    ect.authority[0] = tagged-cose-key-type::new(R.cca-realm-public-key)
    ect.profile = R.eat_profile
    ect.cmtype = evidence

    # set environment to RIM
    ect.environment.class.class-id := tagged-bytes::new(R.cca-realm-initial-measurement)

    # synthesize element from RPV
    em := element-map::new()
    em.element-id = tstr::new("cca.rpv")
    em.element-claims.digests[0].raw-value = tagged-bytes::new(R.cca-realm-personalization-value)

    ect.element-list[0] = em

    ects = APPEND(ects, ect)

    return ects
}
```

