// The real stored-snapshot helpers for the worker test harnesses, whose require() otherwise returns stubs.
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const ts=require('typescript');
const cache={};
function load(name){
 if(cache[name])return cache[name];
 const source=ts.transpileModule(fs.readFileSync(path.join(__dirname,'..','src','lib',name+'.ts'),'utf8'),
  {compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
 const exports={};cache[name]=exports;
 vm.runInThisContext('(function(exports,require){'+source+'\n})')(exports,dep=>load(path.basename(dep,'.ts')));
 return exports;
}
module.exports={storedLib:()=>load('stored-snapshot')};
