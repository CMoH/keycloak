package org.keycloak.protocol.auth41;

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

public class Auth41FirebaseService {

    public static final String AUTH41_FIREBASE_DEVICE_TOKEN = "auth41_device_firebase_token";
    public static final String AUTH41_SERVER_CODE = "auth41_server_code";

    protected static final Logger logger = Logger.getLogger(Auth41FirebaseService.class);

    private final FirebaseApp firebaseApp;

    // TODO: change to a caching create(realm) factory method
    public Auth41FirebaseService(RealmModel realm, String appName) throws FirebaseException {
        FirebaseApp app;
        try {
            app = FirebaseApp.getInstance(appName);
        } catch (IllegalStateException ex) {
            // does not exist
            try {
                // https://firebase.google.com/docs/admin/setup?authuser=0#linux-or-macos
                String refreshToken = realm.getAuthenticatorConfigByAlias("auth41").getConfig().get(Auth41AuthenticatorFactory.FIREBASE_APPLICATION_CREDENTIALS);
                String databaseUrl = realm.getAuthenticatorConfigByAlias("auth41").getConfig().get(Auth41AuthenticatorFactory.FIREBASE_DATABASE_URL); // e.g. "https://<DATABASE_NAME>.firebaseio.com/"
                GoogleCredentials credentials = GoogleCredentials.fromStream(new ByteArrayInputStream(refreshToken.getBytes(StandardCharsets.UTF_8)));
                FirebaseOptions.Builder optionsBuilder = FirebaseOptions.builder()
                        .setCredentials(credentials);
                if (!StringUtil.isNullOrEmpty(databaseUrl)) {
                    optionsBuilder.setDatabaseUrl(databaseUrl);
                }
                app = FirebaseApp.initializeApp(optionsBuilder.build(), appName);
            } catch (Exception e) {
                throw new FirebaseException(ErrorCode.UNAVAILABLE, "failed to initialise firebase services", e);
            }
        }
        firebaseApp = app;
    }

    public Auth41Session sendNotification(AuthenticationFlowContext context, RealmModel realm, UserModel user, String credentialsId) throws FirebaseMessagingException {

        // TODO: set the device_token and the freeotp entry server_code during registration

        List<String> deviceFirebaseTokens = user.getAttributes().get(AUTH41_FIREBASE_DEVICE_TOKEN); // This registration token comes from the client FCM SDKs.
        List<String> serverCodes = user.getAttributes().get(AUTH41_SERVER_CODE);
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
        if (StringUtil.isNotBlank(credentialsId)) {
            messageBuilder.putData("credentials_id", credentialsId);
        }

        logger.tracef("sending notification with correlation id %s for user %s in realm %s to device %s, server code %s", correlationId, user.getUsername(), realm.getName(),
                deviceFirebaseToken, serverCode);
        String messageId = FirebaseMessaging.getInstance(firebaseApp).send(messageBuilder.build());

        Instant now = Instant.now();
        Auth41Session auth41Session = new Auth41Session();
        auth41Session.setTimestamp(now);
        auth41Session.setExpirationTimestamp(now.plus(Auth41Session.AUTH41_SESSION_DURATION)); // TODO: set expiration timestamp according to the OTP policy
        auth41Session.setServerCode(serverCode);
        auth41Session.setCorrelationId(correlationId);
        auth41Session.setRealmId(realm.getId());

        logger.tracef("sent notification %s with correlation id %s for user %s in realm %s -> new auth41 session %s", messageId, correlationId, user.getUsername(), realm.getName(), auth41Session);

        return auth41Session;
    }
}
