const express = require("express");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");

const User = require("./models/User");

const app = express();
app.use(express.json());

mongoose.connect("mongodb://127.0.0.1:27017/authdb")
.then(()=>console.log("MongoDB Connected"))
.catch(err=>console.log(err));

const SECRET = "mysecretkey";

let blacklist = [];


// SIGNUP (Prevent duplicate email)
app.post("/signup", async (req,res)=>{

const {name,email,password,role} = req.body;

const existingUser = await User.findOne({email});

if(existingUser){
return res.json({message:"Email already exists"});
}

const user = new User({
name,
email,
password,
role
});

await user.save();

res.json({message:"User registered"});
});


// LOGIN
app.post("/login", async(req,res)=>{

const {email,password} = req.body;

const user = await User.findOne({email});

if(!user){
return res.json({message:"User not found"});
}

if(user.password !== password){
return res.json({message:"Wrong password"});
}

const token = jwt.sign(
{ id:user._id , role:user.role },
SECRET
);

res.json({token});

});


// VERIFY TOKEN
function verifyToken(req,res,next){

const token = req.headers["authorization"];

if(!token){
return res.json({message:"Token required"});
}

if(blacklist.includes(token)){
return res.json({message:"Token invalid"});
}

try{
const decoded = jwt.verify(token,SECRET);
req.user = decoded;
next();
}
catch(err){
res.json({message:"Invalid token"});
}

}


// ADMIN CHECK
function verifyAdmin(req,res,next){

if(req.user.role !== "admin"){
return res.status(403).json({message:"Admin only"});
}

next();

}


// ADMIN ROUTE
app.get("/admin",verifyToken,verifyAdmin,(req,res)=>{

res.json({message:"Welcome Admin"});

});


// LOGOUT
app.post("/logout",verifyToken,(req,res)=>{

const token = req.headers["authorization"];

blacklist.push(token);

res.json({message:"Logged out successfully"});

});


app.listen(3000,()=>{
console.log("Server running on port 3000");
});