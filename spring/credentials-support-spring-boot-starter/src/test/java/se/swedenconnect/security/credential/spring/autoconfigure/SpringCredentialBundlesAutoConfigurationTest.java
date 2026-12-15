/*
 * Copyright 2020-2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.security.credential.spring.autoconfigure;

import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.test.util.ReflectionTestUtils;
import se.swedenconnect.security.credential.KeyStoreCredential;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;
import se.swedenconnect.security.credential.ReloadablePkiCredential;
import se.swedenconnect.security.credential.bundle.CredentialBundleRegistry;
import se.swedenconnect.security.credential.bundle.CredentialBundles;
import se.swedenconnect.security.credential.config.ConfigurationResourceLoader;
import se.swedenconnect.security.credential.factory.KeyStoreFactory;
import se.swedenconnect.security.credential.factory.PkiCredentialFactory;
import se.swedenconnect.security.credential.monitoring.CredentialMonitorBean;
import se.swedenconnect.security.credential.monitoring.DefaultCredentialMonitorBean;
import se.swedenconnect.security.credential.monitoring.DefaultCredentialTestFunction;
import se.swedenconnect.security.credential.spring.actuator.CredentialMonitorHealthIndicator;

import java.io.InputStream;
import java.security.KeyStore;
import java.util.List;

/**
 * Test cases for {@link SpringCredentialBundlesAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class SpringCredentialBundlesAutoConfigurationTest {

  private final ApplicationContextRunner contextRunner = new ApplicationContextRunner();

  @Test
  void testCreateBeanSetup() {
    this.contextRunner
        .withConfiguration(AutoConfigurations.of(
            SpringCredentialBundlesAutoConfiguration.class, ConvertersAutoConfiguration.class))
        .withPropertyValues(
            "credential.bundles.key-store.keystore1.location=classpath:test-1.jks",
            "credential.bundles.key-store.keystore1.password=secret",
            "credential.bundles.jks.test1.store-reference=keystore1",
            "credential.bundles.jks.test1.name=Test1",
            "credential.bundles.jks.test1.key.alias=test1",
            "credential.bundles.jks.test1.key.key-password=secret",
            "credential.bundles.jks.test1.monitor=true",
            "credential.monitoring.enabled=true")
        .run(context -> {
          Assertions.assertThat(context).hasSingleBean(CredentialBundles.class);
          final CredentialBundles credentialBundles = context.getBean(CredentialBundles.class);
          Assertions.assertThat(credentialBundles.getCredential("test1")).isNotNull();
          Assertions.assertThat(credentialBundles.getKeyStore("keystore1")).isNotNull();

          Assertions.assertThat(context).hasSingleBean(CredentialBundleRegistry.class);
          Assertions.assertThat(context).hasSingleBean(ConfigurationResourceLoader.class);
          Assertions.assertThat(context).hasSingleBean(PkiCredentialFactory.class);
          Assertions.assertThat(context).hasSingleBean(CredentialMonitorBean.class);
        });
  }

  @Test
  void testCreateHealthEndpointExistingCredentialMonitorBean() {

    final CredentialMonitorBean monitorBean = Mockito.mock(CredentialMonitorBean.class);
    Mockito.doNothing().when(monitorBean).test();

    this.contextRunner
        .withConfiguration(AutoConfigurations.of(
            SpringCredentialBundlesAutoConfiguration.class, ConvertersAutoConfiguration.class))
        .withBean(CredentialMonitorBean.class, () -> monitorBean)
        .withPropertyValues(
            "credential.bundles.key-store.keystore1.location=classpath:test-1.jks",
            "credential.bundles.key-store.keystore1.password=secret",
            "credential.bundles.jks.test1.store-reference=keystore1",
            "credential.bundles.jks.test1.name=Test1",
            "credential.bundles.jks.test1.key.alias=test1",
            "credential.bundles.jks.test1.key.key-password=secret",
            "credential.bundles.jks.test1.monitor=true",
            "credential.monitoring.enabled=true",
            "credential.monitoring.health-endpoint-enabled=true")
        .run(context -> Assertions.assertThat(context).hasSingleBean(CredentialMonitorHealthIndicator.class));
  }
  @Test
  void testHealthEndpointPassiveWithCreatedMonitorBean() {
    this.contextRunner
        .withConfiguration(AutoConfigurations.of(
            SpringCredentialBundlesAutoConfiguration.class, ConvertersAutoConfiguration.class))
        .withPropertyValues(
            "credential.monitoring.enabled=true",
            "credential.monitoring.health-endpoint-enabled=true")
        .run(context -> {
          Assertions.assertThat(context).hasSingleBean(DefaultCredentialMonitorBean.class);
          // The indicator listens for events from the created monitor, and has no monitor of its own ...
          Assertions.assertThat(ReflectionTestUtils.getField(
              context.getBean(CredentialMonitorHealthIndicator.class), "monitor")).isNull();
        });
  }

  @Test
  void testHealthEndpointSeveralMonitorBeans() {
    this.contextRunner
        .withConfiguration(AutoConfigurations.of(
            SpringCredentialBundlesAutoConfiguration.class, ConvertersAutoConfiguration.class))
        .withBean("m1", DefaultCredentialMonitorBean.class, () -> new DefaultCredentialMonitorBean(List.of()))
        .withBean("m2", DefaultCredentialMonitorBean.class, () -> new DefaultCredentialMonitorBean(List.of()))
        .withPropertyValues("credential.monitoring.health-endpoint-enabled=true")
        .run(context -> {
          Assertions.assertThat(context).hasNotFailed();
          // The indicator runs its own monitor ...
          Assertions.assertThat(ReflectionTestUtils.getField(
              context.getBean(CredentialMonitorHealthIndicator.class), "monitor")).isNotNull();
        });
  }

  private static final String[] COLLECTION_PROPERTIES = {
      "credential.bundles.key-store.keystore1.location=classpath:test-1.jks",
      "credential.bundles.key-store.keystore1.password=secret",
      "credential.bundles.jks.test1.store-reference=keystore1",
      "credential.bundles.jks.test1.name=Test1",
      "credential.bundles.jks.test1.key.alias=test1",
      "credential.bundles.jks.test1.key.key-password=secret",
      "credential.bundles.jks.test1.monitor=true",
      "credential.collection.credentials[0].bundle=test1",
      "credential.collection.credentials[1].jks.name=Test2",
      "credential.collection.credentials[1].jks.store.location=classpath:test-2.p12",
      "credential.collection.credentials[1].jks.store.password=secret",
      "credential.collection.credentials[1].jks.store.type=PKCS12",
      "credential.collection.credentials[1].jks.key.alias=test2",
      "credential.collection.credentials[1].jks.monitor=true",
      "credential.monitoring.enabled=true" };

  @Test
  void testMonitoredCredentialsWhenCollectionCredentialRemoved() {
    this.contextRunner
        .withConfiguration(AutoConfigurations.of(
            SpringCredentialBundlesAutoConfiguration.class, ConvertersAutoConfiguration.class))
        .withUserConfiguration(RemovingConfiguration.class)
        .withPropertyValues(COLLECTION_PROPERTIES)
        .run(context -> {
          Assertions.assertThat(context).hasNotFailed();
          Assertions.assertThat(getMonitoredNames(context.getBean(DefaultCredentialMonitorBean.class)))
              .containsExactly("Test1");
        });
  }

  @Test
  void testMonitoredCredentialsWhenCollectionCredentialAdded() {
    this.contextRunner
        .withConfiguration(AutoConfigurations.of(
            SpringCredentialBundlesAutoConfiguration.class, ConvertersAutoConfiguration.class))
        .withUserConfiguration(AddingConfiguration.class)
        .withPropertyValues(COLLECTION_PROPERTIES)
        .run(context -> {
          Assertions.assertThat(context).hasNotFailed();
          // The bundle credential is also part of the collection, but is only monitored once ...
          Assertions.assertThat(getMonitoredNames(context.getBean(DefaultCredentialMonitorBean.class)))
              .containsExactly("Test1", "Test2", "Added");
        });
  }

  @SuppressWarnings("unchecked")
  private static List<String> getMonitoredNames(final DefaultCredentialMonitorBean monitorBean) {
    return ((List<ReloadablePkiCredential>) ReflectionTestUtils.getField(monitorBean, "credentials")).stream()
        .map(PkiCredential::getName)
        .toList();
  }

  @Configuration
  static class RemovingConfiguration {

    @Bean
    String remover(@Qualifier("credential-collection") final PkiCredentialCollection collection) {
      collection.removeCredentials(c -> "Test2".equals(c.getName()));
      return "removed";
    }
  }

  @Configuration
  static class AddingConfiguration {

    @Bean
    String adder(@Qualifier("credential-collection") final PkiCredentialCollection collection) throws Exception {
      final KeyStore keyStore;
      try (final InputStream is = new ClassPathResource("test-1.jks").getInputStream()) {
        keyStore = KeyStoreFactory.loadKeyStore(is, "secret".toCharArray(), null, null);
      }
      final KeyStoreCredential credential = new KeyStoreCredential(keyStore, "test1", "secret".toCharArray());
      credential.setName("Added");
      credential.setTestFunction(new DefaultCredentialTestFunction());
      collection.addCredential(credential);
      return "added";
    }
  }

}
