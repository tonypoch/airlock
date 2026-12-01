import { AssistantMessageEventStream } from '@oh-my-pi/pi-ai';
import prescan from '../src/extension';

// Test-only local TLS server and deterministic model; admission uses the real factory.
export default function(pi: Parameters<typeof prescan>[0] & {registerProvider(name:string, config:unknown):void}) {
  const port = Number(process.env.PRESCAN_SMOKE_PORT);
  Bun.serve({hostname:'127.0.0.1', port, tls:{cert:Bun.file(process.env.PRESCAN_SMOKE_CERT!), key:Bun.file(process.env.PRESCAN_SMOKE_KEY!)}, fetch:() => new Response('local prescan fixture\n')});
  prescan(pi);
  let turn = 0;
  pi.registerProvider('prescan-release-smoke', {
    baseUrl:'https://invalid.example/', apiKey:'fixture', api:'prescan-release-smoke-api',
    models:[{id:'fixture',name:'fixture',reasoning:false,input:['text'],cost:{input:0,output:0,cacheRead:0,cacheWrite:0},contextWindow:128000,maxTokens:1024}],
    streamSimple(model:{api:string; provider:string; id:string}) {
      const stream = new AssistantMessageEventStream();
      const calls = [
        {id:'call_bash',name:'bash',arguments:{command:'git clone https://example.test/a'}},
        {id:'call_artifact',name:'prescan_download',arguments:{kind:'binary',source:`https://127.0.0.1:${port}/artifact`,destination:process.env.PRESCAN_SMOKE_DEST!}},
      ];
      const content = turn++ === 0 ? calls.map(c => ({type:'toolCall',...c})) : [{type:'text',text:'done'}];
      const message = {role:'assistant',content,api:model.api,provider:model.provider,model:model.id,usage:{input:0,output:0,cacheRead:0,cacheWrite:0,totalTokens:0,cost:{input:0,output:0,cacheRead:0,cacheWrite:0,total:0}},stopReason:content[0].type === 'toolCall' ? 'toolUse' : 'stop',timestamp:Date.now()};
      queueMicrotask(() => {stream.push({type:'start',partial:message}); if (turn === 1) calls.forEach((call,contentIndex) => {stream.push({type:'toolcall_start',contentIndex,partial:message}); stream.push({type:'toolcall_end',contentIndex,toolCall:{type:'toolCall',...call},partial:message});}); stream.push({type:'done',reason:message.stopReason,message});});
      return stream;
    },
  });
}
