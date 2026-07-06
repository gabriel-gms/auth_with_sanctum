<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use App\Models\User;
use Illuminate\Support\Facades\Auth;
use Laravel\Sanctum\PersonalAccessToken;

class AuthController extends Controller
{
    public function register(Request $request)
    {
        $validator = $request->validate([
            'name' => 'required|min:10|string',
            'email' => 'required|email:rfc,dns|string|min:10|unique:users',
            'password' => 'required|min:8'
        ]);

        $user = User::create([
            'name' => $validator['name'],
            'email' => $validator['email'],
            'password' => Hash::make($validator['password'])
        ]);

        if($user){
            $token = $user->createToken('api_token', ['post:create', 'post:read'])->plainTextToken;
            return response()->json([
                'user' => $user,
                'token' => $token
            ], 201);
        }

        return response()->json([
            'message' => 'erro'
        ], 500);
    }

    public function login(Request $request)
    {
        $validator = $request->validate([
            'email' => 'required|email:rfc,dns|string|min:10',
            'password' => 'required|min:8'
        ]);

        $validate_auth = Auth::attempt(['email'=>$validator['email'], 'password'=>$validator['password']]);

        if($validate_auth){
            $user = User::where('email', $validator['email'])->first();
            $token = $user->createToken('api_token', ['post:create', 'post:read'])->plainTextToken;
            return response()->json([
                'token' => $token
            ], 201);
        }

        return response()->json([
            'message' => 'erro'
        ], 500);
    }

    public function logout(Request $request)
    {
        $validateToken = PersonalAccessToken::findToken($request['token']);

        if($validateToken){
            $validateToken->delete();

            return response()->json([
                'message' => 'token removed'
            ], 201);
        }

        return response()->json([
                'message' => 'invalid token'
            ], 500);
    }
}
