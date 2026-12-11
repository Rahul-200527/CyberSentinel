const express = require('express');
const {readSnapshot,isServerOwner}=require('../services/server-snapshot');
module.exports=function createServerRoutes(db,auth,options) {
    const router=express.Router();
    router.use(auth.requireAPI);
    router.get('/',async(req,res,next)=>{
        try {
            if(!isServerOwner(db,req.userId,options.ownerEmail)) return res.status(403).json({error:'Server telemetry is restricted to the configured owner.'});
            res.json(await readSnapshot(options.filename));
        } catch(error){next(error);}
    });
    return router;
};
