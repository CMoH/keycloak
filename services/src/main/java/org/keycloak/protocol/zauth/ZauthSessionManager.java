package org.keycloak.protocol.zauth;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;

public class ZauthSessionManager {

    private static final ZauthSessionManager SINGLETON = new ZauthSessionManager();

    private final Cache<String, ZauthSession> cache = CacheBuilder.newBuilder()
            .expireAfterWrite(ZauthSession.ZAUTH_SESSION_DURATION.multipliedBy(5)) // TODO: set expiration timestamp according to the OTP policy
            .build();

    public static ZauthSessionManager getInstance() {
        return SINGLETON;
    }

    private ZauthSessionManager() {
    }

    public void addSession(ZauthSession zauthSession) {
        cache.put(zauthSession.getCorrelationId(), zauthSession);
    }

    public void removeSession(String correlationId) {
        cache.invalidate(correlationId);
    }

    public ZauthSession getSession(String correlationId) {
        return cache.getIfPresent(correlationId);
    }

}
