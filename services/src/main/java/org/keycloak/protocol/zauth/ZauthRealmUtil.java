package org.keycloak.protocol.zauth;

import jakarta.ws.rs.core.UriBuilder;
import org.keycloak.forms.login.freemarker.FreeMarkerLoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.services.Urls;
import org.keycloak.urls.HostnameProvider;
import org.keycloak.utils.StringUtil;

import java.net.URI;
import java.util.Map;

public class ZauthRealmUtil {

    private ZauthRealmUtil() {
    }

    public static Map<String, String> buildZauthParameters(RealmModel realm, URI baseUri) {
        if (ZauthRealmUtil.isZauthEnabled(realm)) {
            return Map.of("zauthUrl", ZauthRealmUtil.getZauthEndpointUrl(realm, baseUri).toString());
        } else {
            return Map.of();
        }
    }

    public static boolean isZauthEnabled(RealmModel realm) {
        AuthenticatorConfigModel zauthConfig = realm.getAuthenticatorConfigById("zauth");
        if (zauthConfig == null) {
            return false;
        }
        String refreshToken = zauthConfig.getConfig().get(ZauthFirebaseService.FIREBASE_APPLICATION_CREDENTIALS);
        return StringUtil.isNotBlank(refreshToken);
    }

    /**
     *
     * @param realm
     * @param baseUri The URI base as obtained from {@link FreeMarkerLoginFormsProvider#getTotpUriBuilder()}
     * @return
     */
    public static URI getZauthEndpointUrl(RealmModel realm, URI baseUri) {
        return Urls.realmBase(baseUri).path("{realm-name}").path(ZauthEndpoint.class).build(realm.getName());
    }
}
