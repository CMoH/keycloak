package org.keycloak.protocol.auth41;

import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticator;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticatorFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.Arrays;
import java.util.List;

import static org.keycloak.provider.ProviderConfigProperty.STRING_TYPE;

// SPI registered in org.keycloak.authentication.AuthenticatorFactory
public class Auth41AuthenticatorFactory extends OTPFormAuthenticatorFactory {

    public static final OTPFormAuthenticator SINGLETON = new Auth41Authenticator();
    public static final String PROVIDER_ID = "auth41-otp-form";
    public static final String KEYCLOAK_AUTH41_URL = "auth41-url";
    /**
     * The Google Application Credentials JSON.
     * <p>
     * Obtain the credentials as instructed at Firebase Documentation, page Send a Message using FCM HTTP v1 API, section
     * <a href="https://firebase.google.com/docs/cloud-messaging/send/v1-api#provide-credentials-manually">Provide credentials manually</a>,
     * next paste the contents of the JSON into this field.
     * <p>
     * They can be obtained also from your <em>Service accounts</em>> page in the <a href="https://console.firebase.google.com">Firebase Cloud Console</a>.
     */
    public static final String FIREBASE_APPLICATION_CREDENTIALS = "firebase_application_credentials";
    /**
     * The Firebase Database URL.
     * <p>
     * If missing or empty, we presume the {@link #FIREBASE_APPLICATION_CREDENTIALS} contains the service account token.
     */
    public static final String FIREBASE_DATABASE_URL = "firebase_database_url";

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "OTP Form with Auth41";
    }

    @Override
    public String getHelpText() {
        return "Validates a OTP on a separate OTP form, allowing OTP submission via the Auth41 protocol.";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {

        ProviderConfigProperty firebaseCredentialsJson = new ProviderConfigProperty();
        firebaseCredentialsJson.setType(STRING_TYPE);
        firebaseCredentialsJson.setName(FIREBASE_APPLICATION_CREDENTIALS);
        firebaseCredentialsJson.setLabel("Firebase Application Credentials");
        firebaseCredentialsJson.setHelpText(
                "Obtain the credentials as instructed at Firebase Documentation, page Send a Message using FCM HTTP v1 API, section" +
                " <a href=\"https://firebase.google.com/docs/cloud-messaging/send/v1-api#provide-credentials-manually\">Provide credentials manually</a>," +
                " next paste the contents of the JSON into this field.\n" +
                "Preferably, obtain the credentials also from your project's <em>Service accounts</em> page in the" +
                " <a href=\"https://console.firebase.google.com\">Firebase Cloud Console</a>");

        ProviderConfigProperty firebaseDatabaseUrl = new ProviderConfigProperty();
        firebaseDatabaseUrl.setType(STRING_TYPE);
        firebaseDatabaseUrl.setName(FIREBASE_DATABASE_URL);
        firebaseDatabaseUrl.setLabel("Firebase Database URL");
        firebaseDatabaseUrl.setHelpText("For example, https://<DATABASE_NAME>.firebaseio.com/.\n" +
                "Leave empty if the Firebase Application Credentials contains a <em>Service account</em> token");

        ProviderConfigProperty keycloakAuth41Url = new ProviderConfigProperty();
        keycloakAuth41Url.setType(STRING_TYPE);
        keycloakAuth41Url.setName(KEYCLOAK_AUTH41_URL);
        keycloakAuth41Url.setLabel("Keycloak Auth41 endpoint");
        keycloakAuth41Url.setHelpText("The URL where the authenticator can reach Keycloak.\n" +
                "Leave empty for autodetection");

        return Arrays.asList(firebaseCredentialsJson, firebaseDatabaseUrl, keycloakAuth41Url);
    }

}
