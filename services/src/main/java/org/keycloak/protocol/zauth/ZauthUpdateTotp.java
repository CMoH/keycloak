package org.keycloak.protocol.zauth;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.requiredactions.UpdateTotp;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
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

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        super.requiredActionChallenge(context);

        ZauthSession zauthSession = new ZauthSession();
        zauthSession.setTimestamp(Instant.now());
        zauthSession.setExpirationTimestamp(Instant.now().plus(Duration.ofMinutes(1))); // TODO: get this from the OTP policy settings
        zauthSession.setCorrelationId(UUID.randomUUID().toString());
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
        if (zauthSession == null) {
            super.processAction(context);
            return;
        }

        String challengeResponse = zauthSession.getReceivedOtpCode(); // formData.getFirst("totp");
        String totpSecret = authenticationSession.getAuthNote(Constants.TOTP_SECRET_KEY);  // formData.getFirst("totpSecret");
        String mode = zauthSession.getReceivedMode(); // formData.getFirst("mode");
        String userLabel = zauthSession.getReceivedUserLabel(); // formData.getFirst("userLabel");
        String logoutSessions = "off"; // formData.getFirst("logout-sessions");

        if (zauthSession.isExpired()) {
            Response challenge = context.form()
                    .setAttribute("mode", mode)
                    .addError(new FormMessage(Validation.FIELD_OTP_LABEL, Messages.INVALID_TOTP))
                    .createResponse(UserModel.RequiredAction.CONFIGURE_TOTP);
            context.challenge(challenge);
            return;
        }

        doProcessAction(context, totpSecret, userLabel, challengeResponse, mode, logoutSessions);
    }

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return this;
    }

}
