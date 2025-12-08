package org.keycloak.protocol.zauth;

import com.google.auth.oauth2.GoogleCredentials;
import com.google.firebase.ErrorCode;
import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseException;
import com.google.firebase.FirebaseOptions;
import com.google.firebase.messaging.FirebaseMessaging;
import com.google.firebase.messaging.FirebaseMessagingException;
import com.google.firebase.messaging.Message;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.util.CollectionUtil;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.utils.StringUtil;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public class ZauthFirebaseService {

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
    public static final String ZAUTH_FIREBASE_DEVICE_TOKEN = "zauth_device_firebase_token";
    public static final String ZAUTH_SERVER_CODE = "zauth_server_code";

    protected static final Logger logger = Logger.getLogger(ZauthFirebaseService.class);

    private final FirebaseApp firebaseApp;

    // TODO: change to a caching create(realm) factory method
    public ZauthFirebaseService(RealmModel realm) throws FirebaseException {
        try {
            // https://firebase.google.com/docs/admin/setup?authuser=0#linux-or-macos
            String refreshToken = realm.getAuthenticatorConfigById("zauth").getConfig().get(FIREBASE_APPLICATION_CREDENTIALS);
            String databaseUrl = realm.getAuthenticatorConfigById("zauth").getConfig().get(FIREBASE_DATABASE_URL); // e.g. "https://<DATABASE_NAME>.firebaseio.com/"
            GoogleCredentials credentials = GoogleCredentials.fromStream(new ByteArrayInputStream(refreshToken.getBytes(StandardCharsets.UTF_8)));
            FirebaseOptions.Builder optionsBuilder = FirebaseOptions.builder()
                    .setCredentials(credentials);
            if (!StringUtil.isNullOrEmpty(databaseUrl)) {
                optionsBuilder.setDatabaseUrl(databaseUrl);
            }
            firebaseApp = FirebaseApp.initializeApp(optionsBuilder.build());
        } catch (Exception e) {
            throw new FirebaseException(ErrorCode.UNAVAILABLE, "failed to initialise firebase services", e);
        }
    }

    public ZauthSession sendNotification(AuthenticationFlowContext context, RealmModel realm, UserModel user, String credentialsId) throws FirebaseMessagingException {

        // TODO: set the device_token and the freeotp entry server_code during registration

        List<String> deviceFirebaseTokens = user.getAttributes().get(ZAUTH_FIREBASE_DEVICE_TOKEN); // This registration token comes from the client FCM SDKs.
        List<String> serverCodes = user.getAttributes().get(ZAUTH_SERVER_CODE);
        if (CollectionUtil.isEmpty(deviceFirebaseTokens) || CollectionUtil.isEmpty(serverCodes)) {
            logger.tracef("no device token or server_code for realm %s, user %s", realm.getName(), user.getUsername());
            return null;
        }

        String deviceFirebaseToken = deviceFirebaseTokens.get(0);
        String serverCode = serverCodes.get(0);
        if (CollectionUtil.isEmpty(deviceFirebaseTokens) || CollectionUtil.isEmpty(serverCodes)) {
            logger.tracef("no device token or server_code for realm %s, user %s", realm.getName(), user.getUsername());
            return null;
        }

        String correlationId = UUID.randomUUID().toString();
        Message.Builder messageBuilder = Message.builder()
                .setToken(deviceFirebaseToken)
                .putData("server_code", serverCode)
                .putData("correlation_id", correlationId);
        if (StringUtil.isNullOrEmpty(credentialsId)) {
            messageBuilder.putData("credentials_id", credentialsId);
        }

        logger.tracef("sending notification with correlation id %s for user %s in realm %s to device %s, server code %s", correlationId, user.getUsername(), realm.getName(),
                deviceFirebaseToken, serverCode);
        String messageId = FirebaseMessaging.getInstance(firebaseApp).send(messageBuilder.build());

        Instant now = Instant.now();
        ZauthSession zauthSession = new ZauthSession();
        zauthSession.setTimestamp(now);
        zauthSession.setExpirationTimestamp(now.plus(ZauthSession.ZAUTH_SESSION_DURATION)); // TODO: set expiration timestamp according to the OTP policy
        zauthSession.setServerCode(serverCode);
        zauthSession.setCorrelationId(correlationId);

        logger.tracef("sent notification %s with correlation id %s for user %s in realm %s -> new zauth session %s", messageId, correlationId, user.getUsername(), realm.getName(), zauthSession);

        return zauthSession;
    }
}
