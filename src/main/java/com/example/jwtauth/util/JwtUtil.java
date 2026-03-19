package com.example.jwtauth.util;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import org.springframework.stereotype.Component;
import io.jsonwebtoken.Claims;
import java.util.Date;
@Component
public class JwtUtil {
    private final String SECRET_KEY="mysecretkeymysecretkeymysecretkeymysecretkeymysecretkeymysecretkeymysecret";
    public String generateToken(String username){                                                                         //1 hour
        return Jwts.builder().setSubject(username).setIssuedAt(new Date()).setExpiration(new Date(System.currentTimeMillis()+1000*60*60)).signWith(SignatureAlgorithm.HS256,SECRET_KEY).compact();
                                //stores username inside token                                                                                //prevents tampering
    }
    //extract username from the token
    public String extractUsername(String token){
        return extractClaims(token).getSubject();
    }
    public boolean validateToken(String token,String username){
        return (username.equals(extractUsername(token))&& !isTokenExpired(token));
    }
    private boolean isTokenExpired(String token){
        return extractClaims(token).getExpiration().before(new Date());
    }
    //extractClaims-Parses token & returns all data(claims)
    private Claims extractClaims(String token){
        return Jwts.parser().setSigningKey(SECRET_KEY).parseClaimsJws(token).getBody();
                                                       //*Token is valid,sign is correct
    }
}
