package org.keycloak.protocol.zauth;

import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.requiredactions.UpdateTotp;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.validation.Validation;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

public class ZauthUpdateTotp extends UpdateTotp {

    public static final String CONFIGURE_ZAUTH_OTP = UserModel.RequiredAction.CONFIGURE_TOTP.name() + "zauth";

    public static final String ZAUTH_REGISTRATION_STATUS = "zauth_registration_status";
    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_READY = "READY";

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        String correlationId = UUID.randomUUID().toString();
        context.getAuthenticationSession().setAuthNote(ZauthAuthenticator.ZAUTH_SESSION_ID, correlationId);
        context.getAuthenticationSession().setAuthNote(ZAUTH_REGISTRATION_STATUS, STATUS_PENDING);

        super.requiredActionChallenge(context);

        ZauthSession zauthSession = new ZauthSession();
        zauthSession.setTimestamp(Instant.now());
        zauthSession.setExpirationTimestamp(Instant.now().plus(Duration.ofMinutes(1))); // TODO: get this from the OTP policy settings
        zauthSession.setCorrelationId(correlationId);
        zauthSession.setKeycloakAuthenticationSessionId(context.getAuthenticationSession().getParentSession().getId());
        ZauthSessionManager.getInstance().addSession(zauthSession);
    }

    @Override
    public void processAction(RequiredActionContext context) {
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        String zauthSessionId = authenticationSession.getAuthNote(ZauthAuthenticator.ZAUTH_SESSION_ID);
        if (zauthSessionId == null) {
            super.processAction(context);
            return;
        }

        ZauthSession zauthSession = ZauthSessionManager.getInstance().getSession(zauthSessionId);
        if (zauthSession == null || zauthSession.isExpired()) {
            Response challenge = context.form()
                    .addError(new FormMessage(Validation.FIELD_OTP_LABEL, Messages.INVALID_TOTP))
                    .createResponse(UserModel.RequiredAction.CONFIGURE_TOTP);
            context.challenge(challenge);
            return;
        }

        String challengeResponse = zauthSession.getReceivedOtpCode(); // formData.getFirst("totp");
        String totpSecret = authenticationSession.getAuthNote(Constants.TOTP_SECRET_KEY);  // formData.getFirst("totpSecret");
        String userLabel = zauthSession.getReceivedUserLabel(); // formData.getFirst("userLabel");
        String logoutSessions = "off"; // formData.getFirst("logout-sessions");

        doProcessAction(context, totpSecret, userLabel, challengeResponse, "", logoutSessions);

        // not really needed, so skip removing the note
        authenticationSession.removeAuthNote(ZAUTH_REGISTRATION_STATUS);

        if (context.getStatus() == RequiredActionContext.Status.SUCCESS) {
            // TODO: move things from ZauthEndpoint
        }
    }

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return this;
    }

}
