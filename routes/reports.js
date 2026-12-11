const express=require('express');
const {buildReport,toCSV}=require('../services/reports');
module.exports=function createReportsRoutes(db,auth,options){
 const router=express.Router();router.use(auth.requireAPI);
 router.get(['/', '/download.json','/download.csv'],async(req,res,next)=>{
  try{const report=await buildReport(db,req.userId,options);
   if(req.path==='/download.csv')return res.attachment('cybersentinel-report.csv').type('text/csv; charset=utf-8').send(toCSV(report));
   if(req.path==='/download.json')res.attachment('cybersentinel-report.json');
   res.json(report);
  }catch(error){next(error);}
 });return router;
};
