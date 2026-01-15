package org.keycloak.protocol.auth41;

import jakarta.ws.rs.core.UriBuilder;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.RealmsResource;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.StringUtil;

import java.util.Map;

public class Auth41FormUtils {

    private Auth41FormUtils() {
    }

    public static Map<String, String> buildAuth41UrlQueryParameters(AuthenticationSessionModel authenticationSession, UriBuilder uriBuilder) {
        if (authenticationSession == null) {
            return Map.of();
        }
        RealmModel realm = authenticationSession.getRealm();
        if (!Auth41FormUtils.isAuth41Enabled(realm)) {
            return Map.of();
        }
        return Map.of("auth41Url", Auth41FormUtils.getAuth41EndpointUrl(realm, uriBuilder, true),
                "correlationId", authenticationSession.getAuthNote(Auth41Authenticator.AUTH41_SESSION_ID));
    }


    public static void addFormAttributes(AuthenticationSessionModel authenticationSession, UriBuilder uriBuilder, Map<String, Object> attributes) {
        if (authenticationSession == null) {
            return;
        }
        RealmModel realm = authenticationSession.getRealm();
        if (Auth41FormUtils.isAuth41Enabled(realm)) {
            String auth41SessionId = authenticationSession.getAuthNote(Auth41Authenticator.AUTH41_SESSION_ID);
            if (StringUtil.isNotBlank(auth41SessionId)) {
                attributes.put("auth41SessionId", auth41SessionId);
            }
            attributes.put("auth41Url", getAuth41EndpointUrl(realm, uriBuilder, false));
        }
    }

    public static boolean isAuth41Enabled(RealmModel realm) {
        AuthenticatorConfigModel auth41Config = realm.getAuthenticatorConfigByAlias("auth41");
        if (auth41Config == null) {
            return false;
        }
        String refreshToken = auth41Config.getConfig().get(Auth41AuthenticatorFactory.FIREBASE_APPLICATION_CREDENTIALS);
        return StringUtil.isNotBlank(refreshToken);
    }

    /**
     *
     * @param realm
     * @param url
     * @return
     */
    public static String getAuth41EndpointUrl(RealmModel realm, UriBuilder uriBuilder, boolean useConfig) {
        if (useConfig) {
            AuthenticatorConfigModel auth41Config = realm.getAuthenticatorConfigByAlias("auth41");
            if (auth41Config == null) {
                return "";
            }
            String auth41UrlConfig = auth41Config.getConfig().get(Auth41AuthenticatorFactory.KEYCLOAK_AUTH41_URL);
            if (StringUtil.isNotBlank(auth41UrlConfig)) {
                return auth41UrlConfig;
            }
        }
        return uriBuilder.path(RealmsResource.class).path("{realm-name}").path(Auth41Endpoint.class).replaceQuery(null).build(realm.getName()).toString();
//        return Urls.realmBase(baseUri).path("{realm-name}").path(Auth41Endpoint.class).build(realm.getName());
    }

}
