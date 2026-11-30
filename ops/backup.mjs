import {DatabaseSync} from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
const dir=process.env.DATA_DIR||'data';const out=path.join(dir,'backups');fs.mkdirSync(out,{recursive:true});const db=new DatabaseSync(path.join(dir,'site.sqlite'));const dest=path.join(out,`site-${Date.now()}.sqlite`);db.prepare('VACUUM INTO ?').run(dest);db.close();for(const f of fs.readdirSync(out)){if(/^site-\d+\.sqlite$/.test(f)&&Date.now()-fs.statSync(path.join(out,f)).mtimeMs>30*86400000)fs.unlinkSync(path.join(out,f));}
