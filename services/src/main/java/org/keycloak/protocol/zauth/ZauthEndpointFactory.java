package org.keycloak.protocol.zauth;

import com.sun.xml.ws.server.EndpointFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

// SPI registered in org.keycloak.services.resource.RealmResourceProviderFactory
public class ZauthEndpointFactory implements RealmResourceProviderFactory {

    public static final String PROVIDER_ID = "zauth";

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new ZauthEndpoint(session);
    }

    @Override
    public void init(Config.Scope config) {

    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {

    }

    @Override
    public void close() {

    }

}
