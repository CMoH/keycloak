package org.keycloak.protocol.auth41;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticator;
import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.StringUtil;

import java.util.Collections;
import java.util.List;

/**
 * OTP authenticator that also enables the Auth41 protocol.
 * <p>
 * The authentication fails if the service is unavailable or misconfigured.
 * The administrator should use the plain OTP authenticator if he does not want to enable auth41.
 * However, we allow users to have both auth41 enabled or plain OTP authenticators.
 */
public class Auth41Authenticator extends OTPFormAuthenticator {

    public static final String AUTH41_SESSION_ID = "auth41_session_id";
    public static final String AUTH41_VERIFICATION_STATUS = "auth41_verification_status";
    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_READY = "READY";

    protected static final Logger logger = Logger.getLogger(Auth41Authenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        UserModel user = context.getUser();
        try {
            String authenticatorAlias = context.getAuthenticatorConfig().getAlias();
            Auth41FirebaseService auth41FirebaseService = new Auth41FirebaseService(realm, authenticatorAlias);

            String credentialsId = null;
            // TODO: how do we obtain the credentials ID for the current auth session, if they are custom?
//            CredentialProvider provider = context.getSession().getProvider(CredentialProvider.class, OTPCredentialProviderFactory.PROVIDER_ID);
//            provider.getDefaultCredential(context.getSession(), realm, user);

            Auth41Session auth41Session = auth41FirebaseService.sendNotification(context, realm, user, credentialsId);
            if (auth41Session != null) {
                auth41Session.setKeycloakAuthenticationSessionId(authenticationSession.getParentSession().getId());
                Auth41SessionManager.getInstance().addSession(auth41Session);
                authenticationSession.setAuthNote(AUTH41_SESSION_ID, auth41Session.getCorrelationId());
                authenticationSession.setAuthNote(AUTH41_VERIFICATION_STATUS, STATUS_PENDING);
            } else {
                logger.tracef("auth41 disabled for user %s from realm %s; falling back to plain OTP", user, realm);
            }

            super.authenticate(context);
        } catch (Exception ex) {
            logger.warnf("failed to configure the auth41 firebase service for realm %s", realm.getName(), ex);
            context.getEvent().user(user).error(Errors.INVALID_CONFIG);
            context.failure(AuthenticationFlowError.INTERNAL_ERROR);
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        Auth41Session auth41Session;
        String correlationId = context.getAuthenticationSession().getAuthNote(AUTH41_SESSION_ID);
        if (correlationId != null) {
            auth41Session = Auth41SessionManager.getInstance().getSession(correlationId);
        } else {
            auth41Session = null;
        }

        if (auth41Session != null && !context.getRealm().getId().equals(auth41Session.getRealmId())) {
            auth41Session = null;
        }

        if (auth41Session == null || auth41Session.isExpired() || StringUtil.isBlank(auth41Session.getReceivedOtpCode())) {
            // fallback to form-based authentication
            validateOTP(context);
        } else {
            doValidateOTP(context, auth41Session.getReceivedOtpCode(), auth41Session.getReceivedSelectedCredentialId());
            Auth41SessionManager.getInstance().removeSession(correlationId);
        }
    }

    @Override
    public List<RequiredActionFactory> getRequiredActions(KeycloakSession session) {
        return Collections.singletonList((Auth41UpdateTotp)session.getKeycloakSessionFactory().getProviderFactory(RequiredActionProvider.class, UserModel.RequiredAction.CONFIGURE_TOTP.name()));
    }
}
