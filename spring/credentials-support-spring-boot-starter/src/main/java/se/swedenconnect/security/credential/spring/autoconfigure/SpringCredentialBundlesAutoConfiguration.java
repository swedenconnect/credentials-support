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

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ResourceLoader;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;
import se.swedenconnect.security.credential.ReloadablePkiCredential;
import se.swedenconnect.security.credential.bundle.ConfigurationCredentialBundleRegistrar;
import se.swedenconnect.security.credential.bundle.CredentialBundleRegistrar;
import se.swedenconnect.security.credential.bundle.CredentialBundleRegistry;
import se.swedenconnect.security.credential.bundle.CredentialBundles;
import se.swedenconnect.security.credential.bundle.DefaultCredentialBundleRegistry;
import se.swedenconnect.security.credential.config.ConfigurationResourceLoader;
import se.swedenconnect.security.credential.factory.PkiCredentialFactory;
import se.swedenconnect.security.credential.monitoring.CredentialMonitorBean;
import se.swedenconnect.security.credential.monitoring.DefaultCredentialMonitorBean;
import se.swedenconnect.security.credential.spring.actuator.CredentialMonitorHealthIndicator;
import se.swedenconnect.security.credential.spring.config.SpringConfigurationResourceLoader;
import se.swedenconnect.security.credential.spring.monitoring.CredentialMonitoringCallbacks;

import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Autoconfiguration class for setting up credential bundles, collections and monitoring.
 *
 * @author Martin Lindström
 */
@AutoConfiguration
@EnableConfigurationProperties(SpringCredentialConfigurationProperties.class)
public class SpringCredentialBundlesAutoConfiguration {

  /** Configuration properties. */
  private final SpringCredentialConfigurationProperties properties;

  /** Spring resource loader. */
  private final ResourceLoader resourceLoader;

  /** If we set up a {@link DefaultCredentialMonitorBean}, this property is assigned. */
  private boolean createdMonitorWithEvents = false;

  /**
   * Tells whether this configuration created the {@link DefaultCredentialMonitorBean}, which publishes events for
   * monitoring results.
   *
   * @return {@code true} if the monitor bean was created by this configuration
   */
  boolean isCreatedMonitorWithEvents() {
    return this.createdMonitorWithEvents;
  }

  /**
   * Constructor.
   *
   * @param properties configuration properties
   */
  public SpringCredentialBundlesAutoConfiguration(
      final SpringCredentialConfigurationProperties properties, final ResourceLoader resourceLoader) {
    this.properties = properties;
    this.resourceLoader = resourceLoader;
  }

  /**
   * Sets up a {@link ConfigurationResourceLoader} bean.
   *
   * @return a {@link ConfigurationResourceLoader} bean
   */
  @ConditionalOnMissingBean
  @Bean
  ConfigurationResourceLoader configurationResourceLoader() {
    return new SpringConfigurationResourceLoader(this.resourceLoader);
  }

  /**
   * Bean responsible for registering credentials and key stores.
   *
   * @param configurationResourceLoader a {@link ConfigurationResourceLoader} bean
   * @return {@link CredentialBundleRegistrar} bean
   */
  @Bean
  CredentialBundleRegistrar credentialsBundlesRegistrar(final ConfigurationResourceLoader configurationResourceLoader) {
    return new ConfigurationCredentialBundleRegistrar(this.properties.getBundles(), configurationResourceLoader);
  }

  /**
   * Creates a bean that implements both the {@link CredentialBundles} and the {@link CredentialBundleRegistry}
   * interfaces.
   *
   * @param registrars credential registrars
   * @return a {@link DefaultCredentialBundleRegistry} bean
   */
  @Bean
  @ConditionalOnMissingBean({ CredentialBundles.class, CredentialBundleRegistry.class })
  DefaultCredentialBundleRegistry credentialBundlesRegistry(
      final ObjectProvider<CredentialBundleRegistrar> registrars) {
    final DefaultCredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();
    registrars.orderedStream().forEach((registrar) -> registrar.register(registry));
    return registry;
  }

  /**
   * Creates a {@link PkiCredentialFactory} bean.
   *
   * @param credentialBundles the credential bundle bean
   * @param configurationResourceLoader the resource loader
   * @return a {@link PkiCredentialFactory}
   */
  @Bean
  @ConditionalOnMissingBean
  PkiCredentialFactory pkiCredentialFactory(final CredentialBundles credentialBundles,
      final ConfigurationResourceLoader configurationResourceLoader) {
    return new PkiCredentialFactory(credentialBundles, configurationResourceLoader, true);
  }

  /**
   * Creates a {@link PkiCredentialCollection} bean named {@code credential-collection}.
   *
   * @param pkiCredentialFactory the credential factory
   * @return a {@link PkiCredentialCollection} bean
   * @throws Exception for errors creating the credentials
   */
  @Bean("credential-collection")
  PkiCredentialCollection pkiCredentialCollection(final PkiCredentialFactory pkiCredentialFactory) throws Exception {
    return this.properties.getCollection().credentials().isPresent()
        ? pkiCredentialFactory.createCredentialCollection(this.properties.getCollection())
        : new PkiCredentialCollection(Collections.emptyList());
  }

  /**
   * Creates a {@link CredentialMonitorBean}.
   *
   * @param credentialBundles the bundles holding credentials
   * @param collection a collection that also holds credentials
   * @param eventPublisher for publishing events
   * @return a {@link DefaultCredentialMonitorBean}
   */
  @ConditionalOnMissingBean(CredentialMonitorBean.class)
  @ConditionalOnBooleanProperty("credential.monitoring.enabled")
  @Bean
  DefaultCredentialMonitorBean credentialMonitorBean(final CredentialBundles credentialBundles,
      @Qualifier("credential-collection") final PkiCredentialCollection collection,
      final ApplicationEventPublisher eventPublisher) {

    final List<ReloadablePkiCredential> credentials = getCredentialsForMonitoring(credentialBundles, collection);
    final CredentialMonitoringCallbacks callbacks = new CredentialMonitoringCallbacks(eventPublisher);

    final DefaultCredentialMonitorBean monitorBean = new DefaultCredentialMonitorBean(credentials);
    monitorBean.setTestSuccessCallback(callbacks.getTestSuccessCallback());
    monitorBean.setFailureCallback(callbacks.getTestFailureCallback());
    monitorBean.setReloadSuccessCallback(callbacks.getReloadSuccessCallback());
    monitorBean.setReloadFailureCallback(callbacks.getReloadFailureCallback());

    this.createdMonitorWithEvents = true;
    return monitorBean;
  }

  /**
   * Gets the credentials to monitor: the bundle credentials and the credentials of the collection that have a test
   * function. The credentials are taken from the collection itself, since the application may have added or removed
   * credentials after the collection was created from the configuration.
   *
   * @param credentialBundles the bundles holding credentials
   * @param collection a collection that also holds credentials
   * @return the credentials to monitor
   */
  static List<ReloadablePkiCredential> getCredentialsForMonitoring(
      final CredentialBundles credentialBundles, final PkiCredentialCollection collection) {
    final List<String> ids = credentialBundles.getRegisteredCredentials();
    final List<ReloadablePkiCredential> credentials = ids.stream()
        .map(credentialBundles::getCredential)
        .filter(ReloadablePkiCredential.class::isInstance)
        .map(ReloadablePkiCredential.class::cast)
        .filter(c -> c.getTestFunction() != null)
        .collect(Collectors.toList());

    // A collection credential may be a bundle credential (or appear twice), so each credential is only added once ...
    for (final PkiCredential credential : collection.getCredentials()) {
      if (credential instanceof final ReloadablePkiCredential reloadablePkiCredential
          && reloadablePkiCredential.getTestFunction() != null
          && credentials.stream().noneMatch(c -> c == reloadablePkiCredential)) {
        credentials.add(reloadablePkiCredential);
      }
    }
    return credentials;
  }

  /**
   * Configuration for the optional actuator.
   */
  @Configuration
  @ConditionalOnClass(HealthIndicator.class)
  @ConditionalOnBooleanProperty("credential.monitoring.health-endpoint-enabled")
  public static class ActuatorHealthConfiguration {

    private final SpringCredentialConfigurationProperties properties;

    /**
     * Constructor.
     *
     * @param properties the {@link SpringCredentialConfigurationProperties}
     */
    public ActuatorHealthConfiguration(final SpringCredentialConfigurationProperties properties) {
      this.properties = properties;
    }

    /**
     * Creates a {@link CredentialMonitorHealthIndicator} component. If {@link SpringCredentialBundlesAutoConfiguration}
     * has created the {@link DefaultCredentialMonitorBean}, which signals events for monitoring results, the indicator
     * is set up in "passive" mode listening for events. Otherwise, for example if the application defines its own
     * monitor bean, the indicator sets up its own monitor.
     *
     * @param credentialBundles credential bundles (needed for active mode)
     * @param collection a collection that also holds credentials
     * @param defaultCredentialMonitorBean provider for the monitor bean, used if there is exactly one
     * @param autoConfiguration the auto-configuration that may have created the monitor bean
     * @return a {@link CredentialMonitorHealthIndicator} bean
     */
    @ConditionalOnMissingBean(CredentialMonitorHealthIndicator.class)
    @Bean("credential-monitor")
    CredentialMonitorHealthIndicator credentialMonitor(final CredentialBundles credentialBundles,
        @Qualifier("credential-collection") final PkiCredentialCollection collection,
        final ObjectProvider<DefaultCredentialMonitorBean> defaultCredentialMonitorBean,
        final SpringCredentialBundlesAutoConfiguration autoConfiguration) {

      // Getting the monitor bean creates it (and sets the flag) if it has not been created yet. If the application
      // defines several monitor beans, none was created by this configuration ...
      final DefaultCredentialMonitorBean monitorBean = defaultCredentialMonitorBean.getIfUnique();
      return monitorBean != null && autoConfiguration.isCreatedMonitorWithEvents()
          ? new CredentialMonitorHealthIndicator()
          : new CredentialMonitorHealthIndicator(getCredentialsForMonitoring(credentialBundles, collection));
    }

  }

}
