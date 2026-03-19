package com.example.jwtauth.controller;
import com.example.jwtauth.dto.AuthResponse;
import com.example.jwtauth.model.User;
import com.example.jwtauth.repository.UserRepository;
import com.example.jwtauth.service.Userservice;
import com.example.jwtauth.util.JwtUtil;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
public class AuthController {
    private final JwtUtil jwtUtil;
    private final Userservice userservice;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    public AuthController (Userservice userservice,UserRepository userRepository,PasswordEncoder passwordEncoder,JwtUtil jwtUtil){
        this.userservice=userservice;
        this.userRepository=userRepository;
        this.passwordEncoder=passwordEncoder;
        this.jwtUtil=jwtUtil;
    }
        //Register Api
    @PostMapping("/register")
    public AuthResponse register(@RequestBody User user){
        userservice.registerUser(user);
        return new AuthResponse("User Registered Successfully", null) ;
    }
    //login api
    @PostMapping("/login")
    public AuthResponse login(@RequestBody User user){
        User existingUser = userRepository.findByUsername(user.getUsername()).orElse(null);
        if(existingUser == null){
            return new AuthResponse("User not found", null);
        }
        // Else Compare the psw
        if(passwordEncoder.matches(user.getPassword(),existingUser.getPassword())){
            String token = jwtUtil.generateToken(existingUser.getUsername());
            return new AuthResponse("Login Successul", token);
        }
        return new AuthResponse("Invalid Password",null);
    }
}
