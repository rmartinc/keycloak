package org.keycloak.models.utils;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.BiConsumer;

import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.admin.v2.OIDCClientRepresentation;
import org.keycloak.utils.StringUtil;

/**
 * Strip secrets from representations
 */
public class StripSecretsUtilsV2 extends StripSecretsUtils {
    private static final List<Map.Entry<Class<?>, BiConsumer<KeycloakSession, Object>>> REPRESENTATION_FORMATTER = List.of(
            Map.entry(OIDCClientRepresentation.class, (session, o) -> StripSecretsUtilsV2.stripOidcClient((OIDCClientRepresentation) o))
    );

    public static <T> T stripSecrets(KeycloakSession session, T representation) {
        return stripSecrets(session, representation, getBiConsumer(representation));
    }

    protected static BiConsumer<KeycloakSession, Object> getBiConsumer(Object representation) {
        return REPRESENTATION_FORMATTER.stream()
                .filter(e -> e.getKey().isInstance(representation))
                .map(Map.Entry::getValue)
                .findFirst()
                .orElse(null);
    }

    protected static OIDCClientRepresentation stripOidcClient(OIDCClientRepresentation rep) {
        Optional.ofNullable(rep.getAuth())
                .map(OIDCClientRepresentation.Auth::getSecret)
                .filter(StringUtil::isNotBlank)
                .ifPresent(secret -> rep.getAuth().setSecret(maskNonVaultValue(secret)));
        return rep;
    }

}
