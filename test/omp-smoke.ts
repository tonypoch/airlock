import { AssistantMessageEventStream } from '@oh-my-pi/pi-ai';
import { registerPrescan } from '../src/extension';

export default function(pi: Parameters<typeof registerPrescan>[0] & {registerProvider(name:string, config:unknown):void}) {
  registerPrescan(pi, async () => ({status:'published', reasons:[]}));
  let turn = 0;
  pi.registerProvider('prescan-smoke', {
    baseUrl:'https://invalid.example/', apiKey:'fixture', api:'prescan-smoke-api',
    models:[{id:'fixture',name:'fixture',reasoning:false,input:['text'],cost:{input:0,output:0,cacheRead:0,cacheWrite:0},contextWindow:128000,maxTokens:1024}],
    streamSimple(model: {api:string; provider:string; id:string}) {
      const stream = new AssistantMessageEventStream();
      const calls = [
        {id:'call_printf',name:'bash',arguments:{command:'printf prescan_native_ok'}},
        {id:'call_deny',name:'bash',arguments:{command:'printf prescan_native_deny'}},
        {id:'call_download',name:'bash',arguments:{command:'git clone https://example.test/a'}},
        {id:'call_protected',name:'prescan_download',arguments:{kind:'git',source:'https://example.test/a'}},
      ];
      const content = turn++ === 0 ? calls.map(c => ({type:'toolCall',...c})) : [{type:'text',text:'done'}];
      const message = {role:'assistant',content,api:model.api,provider:model.provider,model:model.id,usage:{input:0,output:0,cacheRead:0,cacheWrite:0,totalTokens:0,cost:{input:0,output:0,cacheRead:0,cacheWrite:0,total:0}},stopReason:content[0].type === 'toolCall' ? 'toolUse' : 'stop',timestamp:Date.now()};
      queueMicrotask(() => { stream.push({type:'start',partial:message}); if (turn === 1) calls.forEach((call, contentIndex) => { stream.push({type:'toolcall_start',contentIndex,partial:message}); stream.push({type:'toolcall_end',contentIndex,toolCall:{type:'toolCall', ...call},partial:message}); }); stream.push({type:'done',reason:message.stopReason,message}); });
      return stream;
    },
  });
}
