package com.ttknp.authenjwths256andrs256.configuration.custom_jwt;

import com.ttknp.authenjwths256andrs256.entities.register.LoginModel;
import com.ttknp.authenjwths256andrs256.helpers.auth.UsefulAuthHelper;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.PropertySource;
import org.springframework.stereotype.Service;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Service
@PropertySource(value="classpath:info/jwt.properties", ignoreResourceNotFound=true)
public class JwtService {
    // For JWT HS256 & RS256
    private final Long validityPeriod;
    // For auth JWT
    private String hS256secretKey;
    private PrivateKey ps256PrivateKey;
    private PublicKey ps256PublicKey;

    @Autowired
    public JwtService(@Value("${jwt.validity.period}") Long validityPeriod) {
        this.validityPeriod = validityPeriod;
    }

    public void setHS256secretKey(String hS256secretKey) {
        this.hS256secretKey = hS256secretKey;
    }

    public void setPs256PrivateKey(PrivateKey ps256PrivateKey) {
        this.ps256PrivateKey = ps256PrivateKey;
    }

    public void setPs256PublicKey(PublicKey ps256PublicKey) {
        this.ps256PublicKey = ps256PublicKey;
    }

    // For JWT HS256
    public  <T extends LoginModel> JwtBuilder generateHS256Token(String id, T object) {  // Generate idToken
        Map<String, Object> claims = new HashMap<>();
        Map<String,Object> user = new HashMap<>();
        //
        user.put("username", object.username());
        user.put("password", object.password());
        user.put("email", object.email());
        user.put("createBy", object.createBy());
        user.put("role", object.role());
        claims.put("user", user);
        // Let's set the JWT Claims
        JwtBuilder jwtBuilder = Jwts.builder();
        jwtBuilder.setId(id); // can be null
        jwtBuilder.setSubject(object.username()); // Subject is combination of the username
        jwtBuilder.setClaims(claims); // data for payload
        jwtBuilder.setIssuedAt(new Date());
        jwtBuilder.setExpiration(new Date(System.currentTimeMillis() + validityPeriod)); // plus 1 hour
        // The SignatureAlgorithm.HS512 is JWT signature algorithm we will be using to sign the idToken , We will sign our JWT with our ApiKey secret (256 bits)
        jwtBuilder.signWith(SignatureAlgorithm.HS256, UsefulAuthHelper.convertSecretKeyStringToKeyHmac(hS256secretKey));
        /*
        {
              "exp": 1747921802,
              "user": {
                "uid": "59aef92e-3d50-45d2-bdfb-19051c6df16f",
                "password": "12345",
                "createBy": "Admin",
                "role": "ADMIN",
                "email": "Admin@hotmail.com",
                "username": "Admin"
              },
              "iat": 1747918202
        }
        */
        return jwtBuilder;
    }

    public Claims getClaimsFromHS256Token(String token) { // Decode a idToken to Claims
        Key key = UsefulAuthHelper.convertSecretKeyStringToKeyHmac(hS256secretKey);
        return Jwts.parser()
                .setSigningKey(key)
                .parseClaimsJws(token)
                .getBody();
    }

    // For JWT RS256
    public  <T extends LoginModel> JwtBuilder generateRS256Token(String id, T object) {   // for generate idToken
        Map<String, Object> claims = new HashMap<>();
        Map<String,Object> user = new HashMap<>();
        // This is Principle
        user.put("username", object.username());
        user.put("password", object.password());
        user.put("email", object.email());
        user.put("createBy", object.createBy());
        user.put("role", object.role());
        // This is Claim
        claims.put("user", user);
        // Let's set the JWT Claims
        JwtBuilder jwtBuilder = Jwts.builder();
        jwtBuilder.setId(id); // can be null
        jwtBuilder.setSubject(object.username()); // Subject is combination of the username
        jwtBuilder.setClaims(claims); // data for payload
        jwtBuilder.setIssuedAt(new Date());
        jwtBuilder.setExpiration(new Date(System.currentTimeMillis() + validityPeriod)); // plus 1 hour
        jwtBuilder.signWith(SignatureAlgorithm.RS256, ps256PrivateKey); // Use the signWith method specifying the PrivateKey and the RS256 algorithm
        return jwtBuilder;
    }

    public Claims getClaimsFromRS256Token(String token) { // Decode a idToken
        return Jwts.parser()
                .setSigningKey(ps256PublicKey)
                .parseClaimsJws(token)
                .getBody();
    }

}
