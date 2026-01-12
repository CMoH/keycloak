package org.keycloak.protocol.zauth;

import jakarta.ws.rs.core.UriBuilder;
import org.keycloak.forms.login.freemarker.model.UrlBean;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.RealmsResource;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.StringUtil;

import java.util.Map;

public class ZauthFormUtils {

    private ZauthFormUtils() {
    }

    public static Map<String, String> buildZauthParameters(AuthenticationSessionModel authenticationSession, UriBuilder uriBuilder) {
        if (authenticationSession == null) {
            return Map.of();
        }
        RealmModel realm = authenticationSession.getRealm();
        if (!ZauthFormUtils.isZauthEnabled(realm)) {
            return Map.of();
        }
        return Map.of("zauthUrl", ZauthFormUtils.getZauthEndpointUrl(realm, uriBuilder),
                "correlationId", authenticationSession.getAuthNote(ZauthAuthenticator.ZAUTH_SESSION_ID));
    }


    public static void addFormAttributes(AuthenticationSessionModel authenticationSession, UriBuilder uriBuilder, Map<String, Object> attributes) {
        if (authenticationSession == null) {
            return;
        }
        RealmModel realm = authenticationSession.getRealm();
        if (ZauthFormUtils.isZauthEnabled(realm)) {
            String zauthSessionId = authenticationSession.getAuthNote(ZauthAuthenticator.ZAUTH_SESSION_ID);
            if (StringUtil.isNotBlank(zauthSessionId)) {
                attributes.put("zauthSessionId", zauthSessionId);
            }
            attributes.put("zauthUrl", getZauthEndpointUrl(realm, uriBuilder));
        }
    }

    public static boolean isZauthEnabled(RealmModel realm) {
        AuthenticatorConfigModel zauthConfig = realm.getAuthenticatorConfigByAlias("zauth");
        if (zauthConfig == null) {
            return false;
        }
        String refreshToken = zauthConfig.getConfig().get(ZauthAuthenticatorFactory.FIREBASE_APPLICATION_CREDENTIALS);
        return StringUtil.isNotBlank(refreshToken);
    }

    /**
     *
     * @param realm
     * @param url
     * @return
     */
    public static String getZauthEndpointUrl(RealmModel realm, UriBuilder uriBuilder) {
//        AuthenticatorConfigModel zauthConfig = realm.getAuthenticatorConfigByAlias("zauth");
//        if (zauthConfig == null) {
//            return "";
//        }
//        String zauthUrlConfig = zauthConfig.getConfig().get(ZauthAuthenticatorFactory.KEYCLOAK_ZAUTH_URL);
//        if (StringUtil.isNotBlank(zauthUrlConfig)) {
//            return zauthUrlConfig;
//        }
        return uriBuilder.path(RealmsResource.class).path("{realm-name}").path(ZauthEndpoint.class).replaceQuery(null).build(realm.getName()).toString();
//        return Urls.realmBase(baseUri).path("{realm-name}").path(ZauthEndpoint.class).build(realm.getName());
    }

}
