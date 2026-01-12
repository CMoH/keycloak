package org.keycloak.protocol.zauth;

import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticator;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.validation.Validation;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.StringUtil;

import java.util.Collections;
import java.util.List;

/**
 * OTP authenticator that also enables the Zauth protocol.
 * <p>
 * The authentication fails if the service is unavailable or misconfigured.
 * The administrator should use the plain OTP authenticator if he does not want to enable zauth.
 * However, we allow users to have both zauth enabled or plain OTP authenticators.
 */
public class ZauthAuthenticator extends OTPFormAuthenticator {

    public static final String ZAUTH_SESSION_ID = "zauth_session_id";
    public static final String ZAUTH_VERIFICATION_STATUS = "zauth_verification_status";
    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_READY = "READY";

    protected static final Logger logger = Logger.getLogger(ZauthAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        UserModel user = context.getUser();
        try {
            String authenticatorAlias = context.getAuthenticatorConfig().getAlias();
            ZauthFirebaseService zauthFirebaseService = new ZauthFirebaseService(realm, authenticatorAlias);

            String credentialsId = null;
            // TODO: how do we obtain the credentials ID for the current auth session, if they are custom?
//            CredentialProvider provider = context.getSession().getProvider(CredentialProvider.class, OTPCredentialProviderFactory.PROVIDER_ID);
//            provider.getDefaultCredential(context.getSession(), realm, user);

            ZauthSession zauthSession = zauthFirebaseService.sendNotification(context, realm, user, credentialsId);
            if (zauthSession != null) {
                zauthSession.setKeycloakAuthenticationSessionId(authenticationSession.getParentSession().getId());
                ZauthSessionManager.getInstance().addSession(zauthSession);
                authenticationSession.setAuthNote(ZAUTH_SESSION_ID, zauthSession.getCorrelationId());
                authenticationSession.setAuthNote(ZAUTH_VERIFICATION_STATUS, STATUS_PENDING);
            } else {
                logger.tracef("zauth disabled for user %s from realm %s; falling back to plain OTP", user, realm);
            }

            super.authenticate(context);
        } catch (Exception ex) {
            logger.warnf("failed to configure the zauth firebase service for realm %s", realm.getName(), ex);
            context.getEvent().user(user).error(Errors.INVALID_CONFIG);
            context.failure(AuthenticationFlowError.INTERNAL_ERROR);
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        ZauthSession zauthSession;
        String correlationId = context.getAuthenticationSession().getAuthNote(ZAUTH_SESSION_ID);
        if (correlationId != null) {
            zauthSession = ZauthSessionManager.getInstance().getSession(correlationId);
        } else {
            zauthSession = null;
        }

        if (zauthSession == null || zauthSession.isExpired() || StringUtil.isBlank(zauthSession.getReceivedOtpCode())) {
            validateOTP(context);
        } else {
            doValidateOTP(context, zauthSession.getReceivedOtpCode(), zauthSession.getReceivedSelectedCredentialId());
            ZauthSessionManager.getInstance().removeSession(correlationId);
        }
    }

    @Override
    public List<RequiredActionFactory> getRequiredActions(KeycloakSession session) {
        return Collections.singletonList((ZauthUpdateTotp)session.getKeycloakSessionFactory().getProviderFactory(RequiredActionProvider.class, UserModel.RequiredAction.CONFIGURE_TOTP.name()));
    }
}
