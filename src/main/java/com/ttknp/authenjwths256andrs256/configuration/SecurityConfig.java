package com.ttknp.authenjwths256andrs256.configuration;

import com.ttknp.authenjwths256andrs256.configuration.custom_jwt.JwtRequestFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);
    private final JwtRequestFilter jwtRequestFilter;

    @Autowired
    public SecurityConfig(JwtRequestFilter jwtRequestFilter) {
        this.jwtRequestFilter = jwtRequestFilter;
    }

    @Bean
    @Order(1)
    public SecurityFilterChain securityFilterChainH2Control(HttpSecurity http) throws Exception {
        log.debug("securityFilterChainH2Control");
        http
                .cors(Customizer.withDefaults())
                .exceptionHandling(customizer -> customizer.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .sessionManagement(c -> c.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityMatcher("/h2/**")  // Note, it's importance for @Order(...) This chain only matches /api/**
                .authorizeHttpRequests((authorizationManagerRequestMatcherRegistry) -> {
                    authorizationManagerRequestMatcherRegistry.requestMatchers(HttpMethod.POST,"/h2/login").permitAll();
                    authorizationManagerRequestMatcherRegistry.requestMatchers(HttpMethod.GET,"/h2/principal","/h2/claim","/h2/expirationDate","/h2/issueDate").hasAuthority("admin");
                    authorizationManagerRequestMatcherRegistry.anyRequest().authenticated(); // another authenticate all
                })
                .addFilterBefore(this.jwtRequestFilter, BasicAuthenticationFilter.class)
                .csrf().disable();
        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain securityFilterChainPrivateControl(HttpSecurity http) throws Exception {
        log.debug("securityFilterChainPrivateControl");
        http
                .cors(Customizer.withDefaults())
                .exceptionHandling(customizer -> customizer.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .sessionManagement(c -> c.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityMatcher("/private/**")
                .authorizeHttpRequests((authorizationManagerRequestMatcherRegistry) -> {
                    authorizationManagerRequestMatcherRegistry.requestMatchers(HttpMethod.GET,"/private/content","/private/actors").hasAuthority("admin");
                    authorizationManagerRequestMatcherRegistry.anyRequest().authenticated();
                })
                .addFilterBefore(this.jwtRequestFilter, BasicAuthenticationFilter.class)
                .csrf().disable();
        return http.build();
    }


}