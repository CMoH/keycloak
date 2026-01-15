package org.keycloak.protocol.auth41;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;

public class Auth41SessionManager {

    private static final Auth41SessionManager SINGLETON = new Auth41SessionManager();

    private final Cache<String, Auth41Session> cache = CacheBuilder.newBuilder()
            .expireAfterWrite(Auth41Session.AUTH41_SESSION_DURATION.multipliedBy(5)) // TODO: set expiration timestamp according to the OTP policy
            .build();

    public static Auth41SessionManager getInstance() {
        return SINGLETON;
    }

    private Auth41SessionManager() {
    }

    public void addSession(Auth41Session auth41Session) {
        cache.put(auth41Session.getCorrelationId(), auth41Session);
    }

    public void removeSession(String correlationId) {
        cache.invalidate(correlationId);
    }

    public Auth41Session getSession(String correlationId) {
        return cache.getIfPresent(correlationId);
    }

}
