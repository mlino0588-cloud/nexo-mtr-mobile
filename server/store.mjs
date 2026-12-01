import{get,put,BlobNotFoundError,BlobPreconditionFailedError}from'@vercel/blob';
import{readFile,writeFile,mkdir,rename}from'node:fs/promises';
export const fresh=()=>({account:null,session:null,agentHash:null,relayHash:null,seen:0,relaySeen:0,metrics:{apps:[]},events:[],results:[],commands:[],inflight:{},attempts:[],lastPair:0});
// Optimistic concurrency: no response/side effect leaves the process before a successful CAS.
export class BlobStore{
 async load(){try{const r=await get('mtr/state.json',{access:'private',useCache:false});if(!r)return{state:fresh(),etag:null};return{state:JSON.parse(await new Response(r.stream).text()),etag:r.blob.etag}}catch(e){if(e instanceof BlobNotFoundError)return{state:fresh(),etag:null};throw e}}
 async read(){return(await this.load()).state}
 async transact(fn){for(let i=0;i<6;i++){const{state,etag}=await this.load();const result=await fn(state);try{await put('mtr/state.json',JSON.stringify(state),{access:'private',addRandomSuffix:false,allowOverwrite:!!etag,...(etag?{ifMatch:etag}:{}),contentType:'application/json'});return result}catch(e){if(!(e instanceof BlobPreconditionFailedError||(!etag&&/already exists/i.test(e.message))))throw e}}throw Error('Concurrent update, retry')}
}
export class LocalStore{constructor(path='data/state.json'){this.path=path;this.chain=Promise.resolve()}async read(){try{return JSON.parse(await readFile(this.path,'utf8'))}catch(e){if(e.code==='ENOENT')return fresh();throw e}}async transact(fn){const work=this.chain.then(async()=>{const s=await this.read();const result=await fn(s);await mkdir('data',{recursive:true,mode:0o700});await writeFile(this.path+'.tmp',JSON.stringify(s),{mode:0o600});await rename(this.path+'.tmp',this.path);return result});this.chain=work.catch(()=>{});return work}}
export class MemoryStore{constructor(){this.state=fresh();this.chain=Promise.resolve()}async read(){return structuredClone(this.state)}async transact(fn){const work=this.chain.then(async()=>{const s=structuredClone(this.state),r=await fn(s);this.state=s;return r});this.chain=work.catch(()=>{});return work}}
