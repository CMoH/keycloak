package org.keycloak.protocol.zauth;

import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticator;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticatorFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.Arrays;
import java.util.List;

import static org.keycloak.provider.ProviderConfigProperty.STRING_TYPE;

// SPI registered in org.keycloak.authentication.AuthenticatorFactory
public class ZauthAuthenticatorFactory extends OTPFormAuthenticatorFactory {

    public static final String PROVIDER_ID = "zauth-otp-form";
    public static final OTPFormAuthenticator SINGLETON = new ZauthAuthenticator();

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
        return "OTP Form with ZAuth";
    }

    @Override
    public String getHelpText() {
        return "Validates a OTP on a separate OTP form, allowing OTP submission via the ZAuth protocol.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {

        ProviderConfigProperty firebaseCredentialsJson = new ProviderConfigProperty();
        firebaseCredentialsJson.setType(STRING_TYPE);
        firebaseCredentialsJson.setName(ZauthFirebaseService.FIREBASE_APPLICATION_CREDENTIALS);
        firebaseCredentialsJson.setLabel("Firebase Application Credentials");
        firebaseCredentialsJson.setHelpText(
                "Obtain the credentials as instructed at Firebase Documentation, page Send a Message using FCM HTTP v1 API, section" +
                " <a href=\"https://firebase.google.com/docs/cloud-messaging/send/v1-api#provide-credentials-manually\">Provide credentials manually</a>," +
                " next paste the contents of the JSON into this field.\n" +
                "Preferably, obtain the credentials also from your project's <em>Service accounts</em> page in the" +
                " <a href=\"https://console.firebase.google.com\">Firebase Cloud Console</a>");

        ProviderConfigProperty firebaseDatabaseUrl = new ProviderConfigProperty();
        firebaseDatabaseUrl.setType(STRING_TYPE);
        firebaseDatabaseUrl.setName(ZauthFirebaseService.FIREBASE_DATABASE_URL);
        firebaseDatabaseUrl.setLabel("Firebase Database URL");
        firebaseDatabaseUrl.setHelpText("TO, e.g. https://<DATABASE_NAME>.firebaseio.com/.\n" +
                "Leave empty if the, Firebase Application Credentials contains the <em>Service account</em> token");

        return Arrays.asList(firebaseCredentialsJson, firebaseDatabaseUrl);
    }

}
