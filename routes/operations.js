const express=require('express');
const {getOperations,createIncident,STATUSES}=require('../services/operations');
module.exports=function(db,auth,origin){
 const router=express.Router();router.use(auth.requireAPI);
 router.use((req,res,next)=>{
  if(req.method==='GET')return next();
  if(req.get('Origin')!==origin||req.get('X-CS-Request')!=='1')return res.status(403).json({error:'Invalid request origin'});
  if(!req.is('application/json'))return res.status(415).json({error:'JSON content type required'});
  next();
 });
 const validId=id=>/^[1-9]\d*$/.test(String(id))&&Number.isSafeInteger(Number(id));
 router.get('/',(req,res)=>res.json(getOperations(db,req.userId)));
 router.post('/alerts/:id/read',(req,res)=>{
  if(!validId(req.params.id))return res.status(400).json({error:'Invalid alert ID'});
  const result=db.prepare('UPDATE alerts SET is_read=1 WHERE id=? AND user_id=?').run(Number(req.params.id),req.userId);
  if(!result.changes)return res.status(404).json({error:'Alert not found'});
  res.json({message:'Alert marked as read'});
 });
 router.post('/incidents',(req,res)=>{
  const {title,severity,alert_id}=req.body||{};
  if(alert_id!==undefined&&!validId(alert_id))return res.status(400).json({error:'Invalid alert ID'});
  const result=createIncident(db,req.userId,{title,severity,alertId:alert_id===undefined?null:Number(alert_id)});
  if(result.error)return res.status(result.code).json({error:result.error});
  res.status(201).json(result);
 });
 router.post('/incidents/:id/status',(req,res)=>{
  if(!validId(req.params.id)||!STATUSES.includes(req.body?.status))return res.status(400).json({error:'Invalid incident ID or status'});
  const result=db.prepare('UPDATE incidents SET status=? WHERE id=? AND user_id=?').run(req.body.status,Number(req.params.id),req.userId);
  if(!result.changes)return res.status(404).json({error:'Incident not found'});
  res.json({message:'Incident status updated'});
 });
 return router;
};
