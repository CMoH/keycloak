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

    protected static final Logger logger = Logger.getLogger(ZauthAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        super.authenticate(context);

        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        UserModel user = context.getUser();
        try {
            ZauthFirebaseService zauthFirebaseService = new ZauthFirebaseService(realm);

            String credentialsId = null;
            // TODO: how do we obtain the credentials ID for the current auth session, if they are custom?
//            CredentialProvider provider = context.getSession().getProvider(CredentialProvider.class, OTPCredentialProviderFactory.PROVIDER_ID);
//            provider.getDefaultCredential(context.getSession(), realm, user);

            ZauthSession zauthSession = zauthFirebaseService.sendNotification(context, realm, user, credentialsId);
            if (zauthSession != null) {
                authenticationSession.setAuthNote(ZAUTH_SESSION_ID, zauthSession.getCorrelationId());
                zauthSession.setKeycloakAuthenticationSessionId(authenticationSession.getParentSession().getId());
                ZauthSessionManager.getInstance().addSession(zauthSession);
            } else {
                logger.tracef("zauth disabled for user %s from realm %s; falling back to plain OTP", user, realm);
            }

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

        if (zauthSession == null || zauthSession.isConsumed()) {
            validateOTP(context);
        } else {
            validateOTPZauth(context, zauthSession);
            if (zauthSession.isConsumed()) {
                ZauthSessionManager.getInstance().removeSession(correlationId);
            }
        }
    }

    public void validateOTPZauth(AuthenticationFlowContext context, ZauthSession zauthSession) {
        String otp;
        String credentialId;
        if (StringUtil.isNullOrEmpty(zauthSession.getReceivedOtpCode()) || zauthSession.isExpired()) {
            otp = null;
            credentialId = null;
        } else {
            otp = zauthSession.getReceivedOtpCode();
            credentialId = zauthSession.getReceivedSelectedCredentialId();
            zauthSession.setConsumed(true);
        }

        // TODO: the code below is copied from OTPFormAuthenticator.validateOTP, which expects data as form parameters - worth a refactor, if zauth remains in keycloak's codebase
        if (credentialId == null || credentialId.isEmpty()) {
            OTPCredentialModel defaultOtpCredential = getCredentialProvider(context.getSession())
                    .getDefaultCredential(context.getSession(), context.getRealm(), context.getUser());
            credentialId = defaultOtpCredential == null ? "" : defaultOtpCredential.getId();
        }
        context.getEvent().detail(Details.SELECTED_CREDENTIAL_ID, credentialId);
        context.form().setAttribute(SELECTED_OTP_CREDENTIAL_ID, credentialId);

        UserModel userModel = context.getUser();
        boolean userEnabled = enabledUser(context, userModel);
        // the brute force lock might be lifted/user enabled in the meantime -> we need to clear the auth session note
        if (userEnabled) {
            context.getAuthenticationSession().removeAuthNote(AbstractUsernameFormAuthenticator.SESSION_INVALID);
        }
        if ("true".equals(context.getAuthenticationSession().getAuthNote(AbstractUsernameFormAuthenticator.SESSION_INVALID))) {
            context.getEvent().user(context.getUser()).error(Errors.INVALID_AUTHENTICATION_SESSION);
            // challenge already set by calling enabledUser() above
            return;
        }
        if (!userEnabled) {
            // error in context is set in enabledUser/isDisabledByBruteForce
            context.getAuthenticationSession().setAuthNote(AbstractUsernameFormAuthenticator.SESSION_INVALID, "true");
            return;
        }

        if (otp == null) {
            Response challengeResponse = challenge(context, null);
            context.challenge(challengeResponse);
            return;
        }
        boolean valid = context.getUser().credentialManager().isValid(new UserCredentialModel(credentialId, getCredentialProvider(context.getSession()).getType(), otp));
        if (!valid) {
            context.getEvent().user(userModel)
                    .error(Errors.INVALID_USER_CREDENTIALS);
            Response challengeResponse = challenge(context, Messages.INVALID_TOTP, Validation.FIELD_OTP_CODE);
            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, challengeResponse);
            return;
        }

        context.success();
    }

    @Override
    public List<RequiredActionFactory> getRequiredActions(KeycloakSession session) {
        return Collections.singletonList((ZauthUpdateTotp)session.getKeycloakSessionFactory().getProviderFactory(RequiredActionProvider.class, ZauthUpdateTotp.CONFIGURE_ZAUTH_OTP));
    }
}
