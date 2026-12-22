package ch.furchert.homelab.auth.config;

import ch.furchert.homelab.auth.service.PasskeyFeature;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * Everything with an effect on requests exists only while the passkey feature is active (#108): with the feature off,
 * or on with an inconsistent configuration, there is no additional filter chain and no endpoint.
 */
public class PasskeyEnabledCondition implements Condition {

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        return Binder.get(context.getEnvironment()).bind("app.passkey", PasskeyProperties.class)
                .map(PasskeyFeature::isUsable).orElse(false);
    }
}
