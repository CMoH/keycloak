package org.keycloak.protocol.auth41;

import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.requiredactions.UpdateTotp;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.validation.Validation;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

public class Auth41UpdateTotp extends UpdateTotp {

    public static final String CONFIGURE_AUTH41_OTP = UserModel.RequiredAction.CONFIGURE_TOTP.name() + "auth41";

    public static final String AUTH41_REGISTRATION_STATUS = "auth41_registration_status";
    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_READY = "READY";

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        String correlationId = UUID.randomUUID().toString();
        context.getAuthenticationSession().setAuthNote(Auth41Authenticator.AUTH41_SESSION_ID, correlationId);
        context.getAuthenticationSession().setAuthNote(AUTH41_REGISTRATION_STATUS, STATUS_PENDING);

        super.requiredActionChallenge(context);

        Auth41Session auth41Session = new Auth41Session();
        auth41Session.setTimestamp(Instant.now());
        auth41Session.setExpirationTimestamp(Instant.now().plus(Duration.ofMinutes(1))); // TODO: get this from the OTP policy settings
        auth41Session.setCorrelationId(correlationId);
        auth41Session.setRealmId(context.getRealm().getId());
        auth41Session.setKeycloakAuthenticationSessionId(context.getAuthenticationSession().getParentSession().getId());
        Auth41SessionManager.getInstance().addSession(auth41Session);
    }

    @Override
    public void processAction(RequiredActionContext context) {
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        String auth41SessionId = authenticationSession.getAuthNote(Auth41Authenticator.AUTH41_SESSION_ID);
        if (auth41SessionId == null) {
            super.processAction(context);
            return;
        }

        RealmModel realm = authenticationSession.getRealm();
        Auth41Session auth41Session = Auth41SessionManager.getInstance().getSession(auth41SessionId);
        if (auth41Session == null || auth41Session.isExpired() || !realm.getId().equals(auth41Session.getRealmId())) {
            Response challenge = context.form()
                    .addError(new FormMessage(Validation.FIELD_OTP_LABEL, Messages.INVALID_TOTP))
                    .createResponse(UserModel.RequiredAction.CONFIGURE_TOTP);
            context.challenge(challenge);
            return;
        }

        String challengeResponse = auth41Session.getReceivedOtpCode(); // formData.getFirst("totp");
        String totpSecret = authenticationSession.getAuthNote(Constants.TOTP_SECRET_KEY);  // formData.getFirst("totpSecret");
        String userLabel = auth41Session.getReceivedUserLabel(); // formData.getFirst("userLabel");
        String logoutSessions = "off"; // formData.getFirst("logout-sessions");

        doProcessAction(context, totpSecret, userLabel, challengeResponse, "", logoutSessions);

        // not really needed, so skip removing the note
        authenticationSession.removeAuthNote(AUTH41_REGISTRATION_STATUS);

        if (context.getStatus() == RequiredActionContext.Status.SUCCESS) {
            // TODO: move things from Auth41Endpoint
        }
    }

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return this;
    }

}
